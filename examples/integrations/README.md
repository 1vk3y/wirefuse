# Real-World Integration Guides

These guides show how to place WireFuse in front of production frameworks and real APIs with **zero SDK rewrites**.

- [Stripe Test Mode (5-Minute Walkthrough)](stripe-test-mode.md) — Test live financial guardrails, missing-amount protection, and single-use HITL against `https://api.stripe.com` using a free `sk_test_...` key.
- [Claude Code & Anthropic SDK](claude-code.md) — Keep `ANTHROPIC_API_KEY` out of the agent environment while enforcing model allowlists and rolling 24h `max_tokens` limits.
- [LangChain (Python)](langchain.md) — Route LangChain LLM calls and payment tools through WireFuse using `SSL_CERT_FILE` / `REQUESTS_CA_BUNDLE` with transparent `hold`-mode pauses.
- [n8n Workflow Automation](n8n.md) — Run n8n HTTP Request nodes behind WireFuse in Docker with `NODE_EXTRA_CA_CERTS`, network isolation, and optional approval webhooks.
