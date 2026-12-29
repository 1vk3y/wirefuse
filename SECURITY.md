# Security Policy

WireFuse is a security-critical financial egress firewall. We take every vulnerability report seriously and prioritize deterministic, fail-closed fixes over convenience.

## Supported Versions

| Version | Supported | Notes |
| --- | --- | --- |
| `v0.1.x` (including `v0.1.0-rc1`) | Yes | Active security fixes and hardening |
| `< v0.1.0-rc1` (pre-release dev commits) | No | Upgrade to the latest `v0.1.x` release |

## Reporting a Vulnerability

**Please do NOT open a public GitHub issue for suspected security vulnerabilities.**

Instead, report privately using **GitHub Private Vulnerability Reporting**:

- Open an advisory draft at: `https://github.com/1vk3y/wirefuse/security/advisories/new`

Please include as much of the following as possible:

1. **Affected version / commit SHA** (`wirefuse version`).
2. **Vulnerability class** (e.g., policy bypass, parser differential, secret redaction bypass, HITL replay/hijacking, SSRF bypass, ledger/audit integrity issue).
3. **Minimal reproduction** (sanitized `policy.yaml`, exact HTTP request/response or Go test snippet).
4. **Observed vs. expected behavior** and security impact.

### Response Expectations

- **Acknowledgement**: Within 48 hours.
- **Triage & severity assessment**: Within 5 business days.
- **Coordinated disclosure**: We will work with you to validate a fix, ship a patched release, and credit you (if desired) in the release notes and security advisory.

## Scope

### In Scope

- **Egress / Policy Bypass**: Circumventing host/port/method/path matching, SNI/Host binding, `unmatched_host: deny`, payee allowlist/denylist, amount limits, or rolling 24h spend caps.
- **Parser Differentials**: Crafting JSON or `application/x-www-form-urlencoded` requests where WireFuse extracts one amount/payee/currency while the upstream API interprets another.
- **Credential Exposure**: Cross-service secret exfiltration via placeholder substitution, response redaction bypasses (headers, bodies, encodings), or secret leakage into logs/audit records/error responses.
- **HITL Authorization Integrity**: Consuming a single-use approval more than once, modifying payload parameters after approval without triggering `INTENT_MISMATCH`, hijacking a cancelled `hold` grant, or forging Slack/Telegram/Admin approval actions.
- **SSRF / Netguard Bypass**: Reaching loopback, RFC1918 private networks, link-local, or cloud metadata (`169.254.169.254`) when `--allow-private-upstream` is false, including via DNS rebinding.
- **Audit Chain & Ledger Integrity**: Bypassing fail-closed shutdown/denial when the audit chain or spend ledger fails to persist, or modifying `audit.jsonl` undetected by `wirefuse audit verify`.

### Out of Scope (Deployment Prerequisites)

The following rely on host/container isolation outside WireFuse's process boundary and are documented in [`docs/threat-model.md`](docs/threat-model.md):

- An agent running in a network environment that allows direct outbound internet access (`unset HTTPS_PROXY`) without an enclosing firewall, Docker internal network, or Kubernetes Egress `NetworkPolicy`.
- An attacker who already holds root/host access to read WireFuse's process memory, environment variables, `.wirefuse/ca/ca.key`, or secret files.
- Collusion or malicious approval by an authorized human operator.
- Missing upstream idempotency when a network interruption occurs mid-request (WireFuse marks the spend `UNKNOWN`, retains it in the 24h cap, and returns `do_not_retry: true`, but cannot roll back an already-executed remote bank/payment settlement).

## Hardening Checklist for Production Deployments

Before running WireFuse against live payment or high-stakes APIs, verify:

1. **Enforce network-layer proxy pinning**: Run agents inside an isolated container/pod with **no direct internet egress** (see [`docker-compose.yml`](docker-compose.yml) and [`deploy/k8s/egress-networkpolicy.yaml`](deploy/k8s/egress-networkpolicy.yaml)).
2. **Isolate credentials**: Provide real upstream secrets (`WIREFUSE_*` env vars or mode-`0600` secret files) **only** to the WireFuse process—never to the agent container.
3. **Protect the Admin API & UI**: Keep `--admin` bound to loopback (`127.0.0.1:8081`) or a private authenticated tailnet, and supply a high-entropy `--admin-token`.
4. **Lock down approver allowlists**: Always set both `WIREFUSE_SLACK_CHANNEL_IDS` + `WIREFUSE_SLACK_USER_IDS` (or Telegram chat + user IDs) when using shared channels.
5. **Monitor ledger and audit health**: Treat any `STATE_PERSISTENCE_ERROR`, `LEDGER_PERSISTENCE_FAILED`, or `AUDIT_UNAVAILABLE` (`HTTP 503`) as a P1 operational alert requiring immediate operator review before resuming traffic.
6. **Keep `--allow-private-upstream=false`** in production (the default).
