# Zero-Code Integration: Claude Code & Anthropic SDK

Route **Claude Code** (Node.js) or the **Anthropic Python/TypeScript SDK** through WireFuse so:
- The real `ANTHROPIC_API_KEY` never exists inside the agent's shell or container.
- Only allowlisted models (`claude-sonnet-*`, `claude-haiku-*`) are reachable (`unlisted_payee_action: deny`).
- Per-request and rolling 24h `max_tokens` budgets prevent runaway token loops.
- Unmatched egress domains are blocked (`unmatched_host: deny`) unless explicitly added to `policy.yaml`.

## Step 1: Start WireFuse (Trusted Process)

```bash
export WIREFUSE_OPENAI_API_KEY="sk-unused-or-real"
export WIREFUSE_ANTHROPIC_API_KEY="sk-ant-api03-YOUR_REAL_KEY"

./bin/wirefuse serve -c examples/policies/openai-anthropic.yaml
```

> **Tip**: If you only use Anthropic (and don't want to export an unused `WIREFUSE_OPENAI_API_KEY`), copy [`examples/policies/openai-anthropic.yaml`](../policies/openai-anthropic.yaml) and keep only the `ANTHROPIC_API_KEY` secret and `anthropic-messages` service.

## Step 2: Launch Claude Code or Node/Python SDK (Untrusted Agent Shell)

In a separate terminal **without** `WIREFUSE_ANTHROPIC_API_KEY`:

```bash
export HTTPS_PROXY="http://127.0.0.1:8080"
export HTTP_PROXY="http://127.0.0.1:8080"

# Trust WireFuse's local Root CA across Node.js, Python, Go, and curl:
export NODE_EXTRA_CA_CERTS="$(pwd)/.wirefuse/ca/ca.crt"
export SSL_CERT_FILE="$(pwd)/.wirefuse/ca/ca.crt"
export REQUESTS_CA_BUNDLE="$(pwd)/.wirefuse/ca/ca.crt"

# Pass ONLY a dummy placeholder to the SDK/CLI; WireFuse overwrites x-api-key on the wire:
export ANTHROPIC_API_KEY="{{VAULT:ANTHROPIC_API_KEY}}"
```

### Verify with Python `anthropic` SDK

```bash
python3 - <<'PY'
import anthropic

client = anthropic.Anthropic()  # reads ANTHROPIC_API_KEY="{{VAULT:ANTHROPIC_API_KEY}}"
msg = client.messages.create(
    model="claude-sonnet-4-20250514",
    max_tokens=256,
    messages=[{"role": "user", "content": "Reply with OK"}],
)
print(msg.content[0].text)
PY
```

### Verify Model Guardrail Enforcement

If a prompt-injected agent attempts to switch to a disallowed model or requests `max_tokens: 32000`, WireFuse stops it deterministically before forwarding to `api.anthropic.com`:
- Disallowed model -> `403 PAYEE_NOT_IN_ALLOWLIST`
- `max_tokens: 12000` (`> 8192`) -> pauses for single-use human approval (`hold` mode)
- `max_tokens: 32000` (`> 16384`) -> `403 HARD_AMOUNT_LIMIT_EXCEEDED`

### Notes for Claude Code CLI

Claude Code also reaches auxiliary endpoints (e.g., telemetry or GitHub if using `gh`). With `unmatched_host: deny`, only `api.anthropic.com/v1/messages` is permitted by default—add explicit read-only rules (such as [`examples/policies/github.yaml`](../policies/github.yaml)) for any additional APIs you want the coding agent to access.
