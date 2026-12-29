# Kubernetes Anti-Bypass Deployment Templates

## Why Dedicated Gateway Pod + `NetworkPolicy` (Not Just a Naive Same-Pod Sidecar)?

Kubernetes `NetworkPolicy` rules operate at the **Pod** level, not per-container:

- If an untrusted AI agent and WireFuse share the same Pod without privileged `iptables` rules, a `NetworkPolicy` allowing the Pod to reach `api.stripe.com:443` **also allows the compromised agent container to bypass `HTTPS_PROXY` directly**—and both containers share `127.0.0.1` (giving the agent network reachability to the Admin port).
- Running WireFuse in a **dedicated Gateway Deployment** (`app: wirefuse-gateway`) with a strict default-deny Egress `NetworkPolicy` on agent Pods (`role: ai-agent`) eliminates both issues with **zero `NET_ADMIN` privileges**:
  1. Agent Pods can **only** talk to `wirefuse-gateway:8080` and cluster DNS (`:53`). Running `unset HTTPS_PROXY` or opening raw TCP sockets to the internet fails deterministically at L3/L4.
  2. WireFuse binds `--admin=127.0.0.1:8081` inside the gateway Pod—completely unreachable from agent Pods, while still accessible to operators via `kubectl port-forward` (for `/ui` or CLI) or outbound-only Slack Socket Mode / Telegram.
  3. Real API keys live solely in the `wirefuse-secrets` Kubernetes `Secret`, mounted only into the `wirefuse-gateway` Pod.

> **Need 1:1 per-Pod sidecar isolation?** You can optionally place WireFuse as a sidecar inside the agent Pod if you add a `NET_ADMIN` initContainer installing `iptables -t nat`/`OUTPUT` rules permitting direct egress **only** for WireFuse's UID (`65532`) and dropping all other outbound TCP/UDP traffic from the agent's UID. The manifests in this directory implement the zero-privilege Gateway + `NetworkPolicy` pattern recommended for most clusters.

---

## Manifests in This Directory

| File | Purpose |
| --- | --- |
| [`gateway-and-agent.yaml`](gateway-and-agent.yaml) | Hardened `wirefuse-gateway` Deployment + Service + `ConfigMap` + example `ai-agent` Deployment (non-root `65532`, `readOnlyRootFilesystem`, dropped capabilities) |
| [`egress-networkpolicy.yaml`](egress-networkpolicy.yaml) | Strict default-deny Egress `NetworkPolicy` pinning `role: ai-agent` Pods exclusively to `wirefuse-gateway:8080` + DNS, plus Ingress restriction on `wirefuse-gateway` |

> **Prerequisite**: Your cluster CNI must enforce Kubernetes `NetworkPolicy` (e.g., Cilium, Calico, Antrea, or AWS VPC CNI with NetworkPolicy enabled).

---

## Deployment Steps

### 1. Create Namespace & Pre-Provision the Root CA Secret

Generate the Root CA once offline (or via a secure job) so WireFuse holds both `ca.crt` + `ca.key`, while agent Pods receive **only `ca.crt`**:

```bash
kubectl create namespace wirefuse-system

./bin/wirefuse ca init --ca-dir /tmp/wf-ca --export-cert /tmp/wf-ca-public.crt

# Private Secret (mounted ONLY into wirefuse-gateway):
kubectl -n wirefuse-system create secret generic wirefuse-ca-private \
  --from-file=ca.crt=/tmp/wf-ca/ca.crt \
  --from-file=ca.key=/tmp/wf-ca/ca.key

# Public ConfigMap (mounted read-only into ai-agent Pods; contains NO private key):
kubectl -n wirefuse-system create configmap wirefuse-ca-public \
  --from-file=ca.crt=/tmp/wf-ca-public.crt

rm -rf /tmp/wf-ca /tmp/wf-ca-public.crt
```

### 2. Provision Upstream API & Admin Secrets (Gateway Only)

```bash
kubectl -n wirefuse-system create secret generic wirefuse-secrets \
  --from-literal=WIREFUSE_STRIPE_KEY="sk_test_..." \
  --from-literal=WIREFUSE_ADMIN_TOKEN="$(openssl rand -hex 24)" \
  --from-literal=WIREFUSE_SLACK_BOT_TOKEN="" \
  --from-literal=WIREFUSE_SLACK_APP_TOKEN="" \
  --from-literal=WIREFUSE_SLACK_CHANNEL_IDS="" \
  --from-literal=WIREFUSE_SLACK_USER_IDS=""
```

### 3. Apply Manifests & NetworkPolicies

```bash
kubectl apply -f deploy/k8s/gateway-and-agent.yaml
kubectl apply -f deploy/k8s/egress-networkpolicy.yaml
```

### 4. Verify Anti-Bypass Enforcement

```bash
# Confirm direct internet bypass fails inside the agent Pod:
kubectl -n wirefuse-system exec deploy/ai-agent -- \
  sh -c 'unset HTTPS_PROXY HTTP_PROXY; curl -m 3 -v https://example.com'
# -> Expected: connection timeout / blocked by NetworkPolicy

# Access Web Approval Console (/ui) locally via encrypted port-forward:
kubectl -n wirefuse-system port-forward deploy/wirefuse-gateway 8081:8081
# Open http://127.0.0.1:8081/ui
```

> **Single-Replica Ledger Note**: Keep `replicas: 1` on `wirefuse-gateway` with a `PersistentVolumeClaim` (`ReadWriteOnce`) so the rolling 24h spend ledger (`state.json`) and SHA-256 audit chain (`audit.jsonl`) remain durable across restarts. Multi-replica HA cluster storage (`StateBackend`) is tracked in [`ROADMAP.md`](../../ROADMAP.md).
