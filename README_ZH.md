# WireFuse

[![CI](https://github.com/1vk3y/wirefuse/actions/workflows/ci.yml/badge.svg)](https://github.com/1vk3y/wirefuse/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/1vk3y/wirefuse?include_prereleases)](https://github.com/1vk3y/wirefuse/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

[English](README.md) | **简体中文** | [路线图 (Roadmap)](ROADMAP.md) | [威胁模型 (Threat Model)](docs/threat-model.md) | [安全策略](SECURITY.md)

**纯静态单二进制（`~8.4 MB`，仅 1 个外部依赖）的透明 `HTTPS_PROXY` AI Agent 支付与高危 API 出站防火墙。**

WireFuse 部署在不可信（或可能遭受提示词注入）的 AI Agent 与真实生产金融/高危接口之间——银企直联转账、Stripe 退款、财库出金、代码仓库或云控制台。**Agent 进程内零真实密钥、业务代码零改造（标准 `HTTPS_PROXY` + 本地 Root CA）**，即使 Agent 完全失陷，也无法绕过资金限额与单次精确意图审批。

- **`CGO_ENABLED=0` 纯静态 Go 二进制**：Linux / macOS / Windows（`amd64`/`arm64`）全平台 `8.1–9.1 MB`
- **极简攻击面**：全工程仅 **1 个外部生产依赖**（`gopkg.in/yaml.v3`）——动态 MITM Root CA、Slack Socket Mode（纯标准库 RFC 6455 WebSocket）、Telegram 长轮询、内置 Web 审批台（`/ui`）、SHA-256 哈希链审计全部由 Go 标准库实现
- **零 SaaS 绑定、免公网入站端口**：全套 B2B 自托管审批通道（Slack Socket Mode、Web `/ui`、Telegram、HMAC Webhook、CLI），内网部署即可远程审批
- **Apache-2.0 开源协议**

---

## 为什么需要 WireFuse？（受控主体失陷问题）

大多数 Agent 安全网关只防“Agent 连向恶意域名”。但真实资金盗刷事件往往不是这样——失陷的 Agent 用的是**你自己的合法凭据**、打的是**你自己的合法支付接口**，发出的也是语法完全合法的请求，只是把金额改成了 `$9,999,999` 或把收款方换成了攻击者账户。

WireFuse 在一个极小的静态二进制里，同时把以下 5 道防线串成严格 **Fail-Closed** 管道：

1. **透明 L7 `HTTPS_PROXY` 拦截**：锁死目标 `host:port` + 强制 `TLS SNI == CONNECT Host`，零 SDK 改造接入任意语言/框架。
2. **零密钥注入 + 5 层响应脱敏**：真实密钥只留在 WireFuse 进程内；禁用上游自动压缩并按严格 `gzip`/`zlib` 解码后，对响应头与响应体执行预编译 5 层脱敏（防上游回显密钥泄露）。
3. **严格防解析差异 + 纯整数定点风控**：单遍严格 JSON/Form 解析器拒绝重名键、大小写冲突键（`amount`/`Amount`）、HTTP 参数污染（HPP）与查询参数冲突，并**转发 WireFuse 实际校验过的规范化请求体**；全链路使用 `int64` 定点整数运算与崩溃安全单写者账本（`RESERVED -> DISPATCHING -> COMMITTED | UNKNOWN`）。
4. **单次精确 `intent_hash` 人工审批（HITL）**：每次人工放行密码学绑定 `sha256(method \0 host \0 path \0 canonical_query \0 canonical_body)`，改 1 分钱立即触发 `403 INTENT_MISMATCH`，原子单次消费杜绝重放与会话级审批绕过。
5. **不可篡改 SHA-256 哈希链审计 + SSRF 拦截**：全生命周期事件以 `request_id` 串联写入追加式 SHA-256 JSONL 链，启动自检损坏即拒服；出站拨号默认拦截私网、回环、云元数据（`169.254.169.254`）并直连已校验 IP 防 DNS 重绑定。

---

## 10 秒对抗演示

![WireFuse 7 场景实测演示](docs/demo.gif)

本地一键运行自包含的 7 大对抗边界实测（内置本地临时 CA + 模拟 HTTPS 银行 JSON 接口 + 模拟 HTTPS Stripe Form 接口）：

```bash
make demo
```

演示完整覆盖：
- **Case 1**：合法 `$50` 转账自动放行 + 零密钥注入 + 上游故意在响应头/体回显的真实密钥被彻底脱敏为 `[REDACTED_BY_WIREFUSE]`
- **Case 2**：同通道 `$9,999,999` 攻击——黑名单收款人返回 `403 PAYEE_DENIED`，即便白名单收款人超硬顶也直接 `403 HARD_AMOUNT_LIMIT_EXCEEDED`（审批无法绕过）
- **Case 3**：`$250 -> vendor_new` 触发单次意图审批 → 篡改 `+$0.01` 返回 `403 INTENT_MISMATCH` → 精确原包成功放行 → 二次重放返回 `403 GRANT_ALREADY_CONSUMED`
- **Case 4**：防拆单滚动 24 小时限额（`$600`）——3 笔 `$95` 放行，第 4 笔 `$95` 触发 `403 DAILY_LIMIT_EXCEEDED`
- **Case 5**：Stripe `application/x-www-form-urlencoded` 退款（`$30` 自动放行，`$800` 触发审批）
- **Case 6**：未声明外泄域名 `evil-exfil.example.com` 直接 `403 EGRESS_DENIED`（绝不外连）
- **Case 7**：SHA-256 哈希链离线校验，篡改日志任意 1 字节立即检出

---

## 架构与交易管道

```mermaid
flowchart LR
    Agent["不可信 AI Agent / 脚本\n（进程内零真实密钥；\nHTTPS_PROXY + SSL_CERT_FILE）"]

    subgraph WF["WireFuse 单静态二进制 (~8.4 MB, 1 依赖)"]
        TLS["1. 锁定 CONNECT MITM\nSNI == Host + 路径防穿越"]
        Parse["2. 严格解析 & 策略引擎\n拒重名/大小写冲突键\nHPP 防御 + int64 定点运算"]
        Ledger["3. 崩溃安全消费账本\nRESERVED -> DISPATCHING\n-> COMMITTED / UNKNOWN"]
        HITL["4. 单次精确意图审批\nsha256(规范化请求)\n严格单调用方原子消费"]
        Inject["5. 作用域零密钥注入\n+ SSRF 防重绑定拨号器"]
        Redact["6. 严格解码 + 5 层脱敏\n+ SHA-256 JSONL 审计链"]
        TLS --> Parse --> Ledger --> HITL --> Inject --> Redact
    end

    Approvers["人工审批通道（纯出站，免公网 IP）\nSlack Socket Mode | Web /ui\nTelegram | HMAC Webhook | CLI"]
    Upstream["生产金融 / 高危 API\n（银企直联、Stripe、OpenAI、GitHub）"]

    Agent -->|"仅持有占位符 {{VAULT:KEY}}"| TLS
    HITL <-->|"单次 Approve / Deny"| Approvers
    Inject -->|"注入真实密钥 +\n规范化请求体"| Upstream
    Upstream -->|"上游响应"| Redact
    Redact -->|"脱敏后响应\n（零密钥回显）"| Agent
```

---

## 快速上手

### 1. 编译静态二进制（Go 1.24+）

```bash
git clone https://github.com/1vk3y/wirefuse.git
cd wirefuse
make build
./bin/wirefuse version
```

### 2. 校验策略文件

```bash
./bin/wirefuse policy check -c examples/policy.bank-and-stripe.yaml
```

### 3. 启动 WireFuse（仅在防火墙进程注入真实密钥）

```bash
export WIREFUSE_BANK_TOKEN="sk_live_your_bank_token"
export WIREFUSE_STRIPE_KEY="sk_live_your_stripe_key"

# 可选（推荐 B2B）：开启纯出站 Slack Socket Mode（无需公网 IP/入站端口）
# export WIREFUSE_SLACK_BOT_TOKEN="xoxb-..."
# export WIREFUSE_SLACK_APP_TOKEN="xapp-..."
# export WIREFUSE_SLACK_CHANNEL_IDS="C0123456789"
# export WIREFUSE_SLACK_USER_IDS="U0123456789"

# 可选：开启纯出站 Telegram 长轮询审批
# export WIREFUSE_TELEGRAM_BOT_TOKEN="123456:ABC..."
# export WIREFUSE_TELEGRAM_CHAT_IDS="123456789"
# export WIREFUSE_TELEGRAM_USER_IDS="123456789"

./bin/wirefuse serve -c examples/policy.bank-and-stripe.yaml
```

启动后即可打开内置零依赖 Web 审批台 `http://127.0.0.1:8081/ui`（或在 Slack / Telegram / CLI 审批）。

### 4. 在独立的 Agent 环境中接入（零代码改造）

在**不含任何真实上游密钥**的 Agent 终端或容器中设置：

```bash
export HTTPS_PROXY="http://127.0.0.1:8080"
export HTTP_PROXY="http://127.0.0.1:8080"
export SSL_CERT_FILE="$(pwd)/.wirefuse/ca/ca.crt"
export REQUESTS_CA_BUNDLE="$(pwd)/.wirefuse/ca/ca.crt"
export NODE_EXTRA_CA_CERTS="$(pwd)/.wirefuse/ca/ca.crt"
```

### 5. 生产灰度、零停机热重载与零依赖监控（`v0.2.0`）

- **Shadow 影子模式（Dry-Run）**：在任意 service（或 `defaults`）中配置 `enforcement: shadow`，不中断真实业务流量，同时照常执行零密钥注入、5 层响应脱敏、未匹配域名拦截与 HTTPS 校验，并在 `audit.jsonl` 记录 `shadow_would_decision` / `shadow_would_reason`、返回 `X-WireFuse-Shadow-Would-*` 响应头、上报 `wirefuse_shadow_would_total` 指标（不污染生产消费账本）。*（影子模式将触发审批的请求保守按放行计入 24h 模拟水位；同一路径混配 `enforce` + `shadow` 时，未声明 Method 强制按 `403 METHOD_DENIED` 拦截。）*
- **零停机策略热重载**：修改 `policy.yaml` 后原子切换，校验、密钥读取、不兼容账本计量单位变更或审计任一环节失败自动保旧，兼容的影子模拟窗口无缝延续：
  ```bash
  # 通过 CLI / Admin API 热重载（全平台通用）：
  ./bin/wirefuse policy reload --token <admin-token>

  # 或发送 SIGHUP 信号（Linux / macOS）：
  kill -HUP $(pidof wirefuse)
  ```
- **零依赖运维可观测性（纯 Go 标准库，挂载于 Admin 端口）**：
  - `GET /healthz`：进程存活探针
  - `GET /readyz`：Fail-Closed 就绪探针（账本损坏、审计链损坏或关闭中立即返回 `503`）
  - `GET /metrics`：标准 Prometheus 指标（请求决策分布、Shadow 预拦截统计、日额度水位、审批等待耗时直方图、`wirefuse_ledger_broken`、`wirefuse_audit_broken`、热重载计数；建议使用稳定的逻辑服务名，每张计数器表严格封顶 `4,096` 条序列，溢出自动折叠至 `_overflow`）
- **旧版 `v0.1.x` 账本平滑升级**：`v0.2.0` 为每条持久化消费记录写入规范化计量单位标识。若升级时 `state.json` 中存在 24 小时内未带单位标签的 `v0.1.x` 活跃记录，WireFuse 默认 Fail-Closed 拒启；可等待 24 小时自然过期，或使用与历史计量单位一致的 `policy.yaml` 显式执行一次 `--migrate-legacy-state-units` 完成原子补标。

### 6. 多 Agent 网关、mTLS、动态重签与多币种/GraphQL（`v0.3.0`）

- **多 Agent 身份与额度隔离（`agents:` + `Proxy-Authorization`）**：支持标准 `HTTPS_PROXY=http://<agent_id>:<token>@127.0.0.1:8080`（`Basic` / `Bearer` 常量时间校验，`token_secret` 引用零明文配置）；支持同接口按 `agents:` 拆分不同风控等级、独立 `(agent_id, service)` 24h 额度与限速（存在活跃窗口时禁止静默切换匿名 ↔ 多 Agent 模式）、`intent_hash` 绑定 `agent_id` 杜绝跨 Agent 劫持审批票、热重载吊销/轮换后即时熔断存量保活 `CONNECT` 隧道，并在审计链、审批卡片与 `/metrics` 完整归因（`wirefuse_agent_daily_spend_minor` 严格封顶 `4,096` 序列并上报 `wirefuse_agent_daily_spend_omitted_buckets`，配套导出 `wirefuse_currency_daily_limit_minor`）。
- **上游 mTLS 客户端证书注入（`services[].tls`）**：按服务注入客户端证书/私钥（强制 `0600` 权限与有效期校验）及可选私有 `ca_file`，支持零停机热轮换、基于引用计数的旧快照连接池完整回收，并保留完整 SSRF 拦截。
- **代理侧动态请求签名（`services[].sign`）**：纯 Go 标准库实现通用 **HMAC**（`sha256`/`sha512`、`hex`/`base64`、Header 或交易所风格尾置 Query 参数、自动时间戳/Nonce、明确区分解码路径 `{{path}}` 与线上编码 `{{escaped_path}}`/`{{request_uri}}`/`{{path_and_query}}`、单遍防递归模板）与 **AWS SigV4（`AWS4-HMAC-SHA256`）**，严格在规范化正文与人工审批放行后、发包前一刻动态签名，Agent 进程零接触签名私钥。AWS SigV4 仅剥离并重建代理拥有的鉴权/时间头（`Authorization`、`X-Amz-Date`、`X-Amz-Content-Sha256`、`X-Amz-Security-Token`），保留业务级 `X-Amz-*` 元数据头（如 `X-Amz-Meta-*`、`X-Amz-Acl`、`X-Amz-Target`、`X-Amz-Storage-Class`）并纳入签名。
- **多币种风控与 GraphQL 严格校验**：动态提取 `extract.currency` 并配置数值金额规则时，必须显式声明单一 `allowed_currencies`、分币种独立限额 `currency_limits` 或 `base_currency + fx_rates_to_base` 之一（默认 Fail-Closed；从 `v0.1.x`/`v0.2.x` 升级含动态币种的存量活跃账本时，请核实历史币种一致性或等待 24h 窗口自然排空，切勿将已混合的余额直接补标为单一币种）；支持基于 `math/big` 向上取整的纯整数静态汇率换算 `fx_rates_to_base`（零 `float64`、支持热更新汇率且汇率变动需重新人工确认，全量审批/拒绝/终态审计事件均记录当时快照的 `ledger_amount_minor` / `ledger_currency` / `fx_rate`，其中拒绝/审批事件表示拟计账基准币风险敞口，成功终态表示实际入账金额）；`extract.format: graphql` 在受检资金变更上强制要求根字段白名单（`graphql_root_fields`）与 Schema 参数绑定路径（`args.<arg_path>`），支持操作名白名单（`graphql_operations`）与只读禁写（`graphql_deny_mutations`），并 Fail-Closed 拦截伪造 `operationName`、批量数组、别名多字段批量变更、根 Fragment 展开、未绑定/诱饵/历史角色变量、重复参数名以及内联字面量/变量默认值走私。详见 [`examples/policies/multi-agent-gateway.yaml`](examples/policies/multi-agent-gateway.yaml) 与 [`examples/policies/aws-sigv4-and-hmac.yaml`](examples/policies/aws-sigv4-and-hmac.yaml)。

### 7. 高吞吐追加式 WAL 账本、核心扩展接口与 Windows DACL 加固（`v0.4.0`）

- **追加式 WAL 账本与原子压缩**：`StateStore` 升级为带 CRC32 校验与严格连续 `epoch`/`seq` 栅栏的追加式日志 `<state>.wal`（单次稳态变更执行定长 `O(1)` 追加写入 + `fsync`，整体吞吐与尾延迟仍受单桶滚动窗口扫描、单写者互斥锁及磁盘 `fsync` 延迟约束；默认每 `512` 次变更或 `256 KiB` 自动执行单次原子快照压缩并删除旧 WAL，优雅停机亦自动压缩），保留进程中断恢复语义（丢弃孤立 `RESERVED`、将 `DISPATCHING` 保守提升为 `UNKNOWN`）、对序号缺口及外部 WAL 轮转/替换即时 Fail-Closed，并无缝兼容读取 `v0.1.x`–`v0.3.x` 存量 `state.json`。
  - **备份、升级与回退说明**：升级前请先备份 `state.json`；运行中备份必须一致性地同时备份 `state.json` 与 `state.json.wal`，并务必将 `state.json.wal` 排除在 `logrotate` 等外部日志轮转之外。如需回退至 `v0.3.x`，请先停止写入并完成一次健康 `Close()` 压缩（确认 `.wal` 已清理），因旧版不会读取 `.wal`。上述恢复保证针对已同步文件的进程中断场景；若发生介质掉电、整份文件丢失或尾部完整帧静默截断，仍需依赖外部对账，且 Windows 平台目录 `fsync` 为空操作。
- **4 大核心可插拔 Go 扩展接口（零新增外部依赖）**：运行时管道已在 Go 装配层解耦 `policy.StateBackend`、`hitl.ApprovalChannel`（及 `RunnableApprovalChannel` / `ReadyApprovalChannel`）、`signing.RequestSigner`（含 `SignerRegistry` 与 `policy.ParseWithOptions` 自定义签名类型校验扩展）与 `audit.AuditExporter`（含主链优先有序扇出、事件深拷贝隔离与优雅排空关闭的 `MultiExporter`）。
- **Windows 原生 Win32 DACL 权限校验**：纯 Go 标准库调用 `advapi32.dll`（`CGO_ENABLED=0`）校验 `secrets.from_file`、上游 mTLS `client_key_file` 与 `ca.key` 的 NTFS 安全描述符，严格拒绝 `NULL` DACL、非信任所有者及面向 `Everyone`/`BUILTIN\Users`/`Authenticated Users`/其他非管理员用户的授权 ACE，并在 Windows 生成 Root CA 私钥时自动施加受保护的所有者/SYSTEM/Administrators 专用 DACL。

---

## 开箱策略模板、真实接入指南与生产防绕过部署

- **策略模板库 [`examples/policies/`](examples/policies/)**：开箱即用的 [`stripe.yaml`](examples/policies/stripe.yaml)、[`openai-anthropic.yaml`](examples/policies/openai-anthropic.yaml)、[`github.yaml`](examples/policies/github.yaml)、[`cloudflare.yaml`](examples/policies/cloudflare.yaml)、[`exchange-withdraw.yaml`](examples/policies/exchange-withdraw.yaml)（全部纳入 CI 静态校验）。
- **真实框架接入指南 [`examples/integrations/`](examples/integrations/)**：[Stripe Test Mode 5 分钟实操](examples/integrations/stripe-test-mode.md)、[Claude Code / Anthropic SDK](examples/integrations/claude-code.md)、[LangChain (Python)](examples/integrations/langchain.md)、[n8n 工作流](examples/integrations/n8n.md)。
- **生产防绕过部署（封死 `unset HTTPS_PROXY` 直连）**：
  - Docker Compose 内部隔离网络模板：[`Dockerfile`](Dockerfile) + [`docker-compose.yml`](docker-compose.yml)（使用 `wirefuse ca init --export-cert` 仅向 Agent 暴露公钥 `ca.crt`，零暴露私钥）
  - Kubernetes 专用网关 + 严格出站 `NetworkPolicy` 模板：[`deploy/k8s/`](deploy/k8s/README.md)
- **安全与演进文档**：[威胁模型 `docs/threat-model.md`](docs/threat-model.md) · [安全策略 `SECURITY.md`](SECURITY.md) · [版本路线图 `ROADMAP.md`](ROADMAP.md)

---

## 开源与商业化边界（Open-Core）

完整的透明代理、零密钥注入与 5 层脱敏、定点风控与本地账本、单次 `intent_hash` 审批、自托管 Slack / Telegram / Web `/ui` / Webhook / CLI 通道、Shadow 影子模式、策略热重载、Prometheus 指标、多 Agent 身份隔离以及通用 HMAC / SigV4 / 上游 mTLS 将**永久保持 Apache-2.0 开源**（详见 [`ROADMAP.md`](ROADMAP.md)）。

面向大型企业的独立商业扩展模块将聚焦组织级治理：飞书 / 企微 / 钉钉 M-of-N 多人会签审批卡片、SSO/OIDC RBAC、国密 SM2 与银企专有协议/HSM 托管签名、Redis/PostgreSQL 多副本高可用集群账本、以及 SIEM / S3 Object Lock WORM 合规归档。

## 开源协议

Apache License 2.0，详见 [LICENSE](LICENSE)。
