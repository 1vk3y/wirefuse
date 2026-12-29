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

### `v0.1.0` — General Availability & Production Adoption Baseline (In Progress)

*Focus: zero-risk onboarding, SecOps documentation, anti-bypass deployment templates, and closing remaining RC1 test coverage gaps without destabilizing the audited core.*

- **Security & Trust Documentation**: `SECURITY.md`, comprehensive `docs/threat-model.md`, Chinese `README_ZH.md`, and live terminal recording (`docs/demo.tape` + `demo.gif`).
- **Ready-to-Use Policy Templates (`examples/policies/`)**: Pre-validated templates for Stripe, OpenAI/Anthropic, GitHub, Cloudflare, and exchange withdrawal guardrails.
- **Real-World Integration Guides (`examples/integrations/`)**: Zero-code onboarding guides for Stripe Test Mode, Claude Code / Anthropic, LangChain, and n8n.
- **Production Anti-Bypass Deployment Templates**: Multi-stage `Dockerfile` (`~10 MB` non-root static image), isolated `docker-compose.yml`, and Kubernetes Sidecar + strict Egress `NetworkPolicy` manifests (`deploy/k8s/`).
- **Test Debt Closure**: Cross-component real `CONNECT/TLS` post-publish hold-cancellation proxy regression test + `cmd/wirefuse` (`runServe`/CLI) and `internal/demo` integration tests pushing unified cross-package coverage above 80%.

### `v0.2.0` — Zero-Risk Production Operations

*Focus: giving engineering and security teams safe rollout, zero-downtime policy changes, and native observability.*

- **Shadow Mode (Dry-Run)**: Per-service `enforcement: enforce | shadow` (default `enforce`) that runs full extraction, policy evaluation, and audit logging (`shadow_would_action`) without blocking production traffic or polluting enforced daily caps.
- **Zero-Downtime Policy Hot Reload**: `SIGHUP` signal handler + `POST /v1/policy/reload` admin endpoint performing full static & secret validation before atomically swapping active policy (keeping the previous policy on any validation error).
- **Zero-Dependency Observability**: Pure-stdlib Prometheus `/metrics` (decision counters, rolling 24h spend utilization, approval latency, notification drops, `wirefuse_ledger_broken`, `wirefuse_audit_broken`) plus Kubernetes `/healthz` and `/readyz` probes on the admin server.

### `v0.3.0` — Multi-Agent Gateway & Signed Financial APIs

*Focus: graduating from single-agent protection to an organization-wide multi-agent gateway and unlocking signed/mTLS financial & cloud APIs.*

- **Multi-Agent Principal Isolation**: Standard HTTP `Proxy-Authorization` authentication assigning `agent_id` identities, enabling `(agent_id, service)` scoped policies, independent rolling 24h spend caps, and per-agent attribution across audit logs and approval cards.
- **Upstream mTLS Client Certificates**: Per-service client certificate/key injection (`from_file` with strict permissions) while keeping private keys inaccessible to agents.
- **Proxy-Side Dynamic Request Signing**: Configurable generic **HMAC** and **AWS SigV4** signing computed strictly over the validated canonicalized request right before dispatch (unlocking crypto exchanges, payment gateways, and cloud control-plane APIs without exposing signing keys).
- **Payload & Currency Enhancements**: Multi-currency guardrails (per-currency caps or explicit static FX reference rates) and GraphQL operation + `variables` field extraction.

### `v0.4.0` — High-Throughput Storage & Extension Architecture

*Focus: removing single-file snapshot throughput limits and formalizing clean Go extension interfaces.*

- **Append-Only WAL Ledger + Compaction**: Upgrade local `StateStore` from full-snapshot JSON rewrites under a global lock to append-only WAL + periodic compaction while preserving identical crash recovery (`RESERVED` discard, `DISPATCHING -> UNKNOWN`) and fail-closed invariants.
- **Clean Core Extension Interfaces**: Stabilize pluggable Go interfaces inside the Apache-2.0 core without adding external dependencies:
  - `StateBackend` (default: local WAL file lock)
  - `ApprovalChannel` (default: Slack, Telegram, Web `/ui`, Webhook, CLI)
  - `RequestSigner` (default: placeholder injection, generic HMAC/SigV4, upstream mTLS)
  - `AuditExporter` (default: local SHA-256 JSONL hash chain)
- **Windows Hardening**: Native Win32 DACL permission verification for secret and key files on multi-user Windows hosts.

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
