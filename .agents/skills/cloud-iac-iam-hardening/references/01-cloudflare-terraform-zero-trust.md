# Cloudflare Workers, Zero Trust & Terraform IaC Hardening Guide

## 1. Cloudflare Workers & Remote MCP Best Practices
- **Secrets:** Never place API keys, JWT secrets, or DB strings inside `[vars]` / `"vars"` in `wrangler.jsonc`/`wrangler.toml`. Inject via `npx wrangler secret put <NAME>`.
- **SSRF Protection:** Enable `"compatibility_flags": ["nodejs_compat", "global_fetch_strictly_public"]` when Workers perform dynamic outbound `fetch()` calls so requests cannot target private/internal endpoints.
- **Observability (Logs & Traces):** Per Cloudflare's official Workers rules, set **both** `observability.enabled: true` **and** `observability.traces.enabled: true` (the top-level setting alone does not enable traces), emit structured JSON logs, and set `limits.cpu_ms`.
- **Runtime Security (`workers-best-practices`):** Never use `ctx.passThroughOnException()` (fail-open to origin), never store request-scoped state in module globals (isolate cross-request leakage), use `crypto.randomUUID()` / `crypto.getRandomValues()` instead of `Math.random()`, and use `crypto.subtle.timingSafeEqual()` over SHA-256 digests when comparing secrets.
- **Remote MCP, Access & AI Gateway (`cloudflare-one`):** Wrap remote MCP routes (`/mcp`) in `@cloudflare/workers-oauth-provider` with `resourceMetadata: { resource: env.MCP_RESOURCE }` (OAuth 2.1 + PKCE + RFC 8707). Use reusable Access policies (`/access/policies`, not legacy `reusable: false`), use **Service Auth** (not `Allow`) for `CF-Access-Client-Id`/`CF-Access-Client-Secret` tokens, and route LLM calls through **Cloudflare AI Gateway**.

## 2. Terraform / Multi-Cloud IaC Guardrails
- **IAM Least Privilege (`TF-01`):** Ban `Action = "*"` and `Resource = "*"` in IAM policies; scope every role to exact resource ARNs/IDs.
- **Storage Privacy (`TF-02`):** Enforce `block_public_acls = true`, `block_public_policy = true`, `ignore_public_acls = true`, `restrict_public_buckets = true` on S3/R2/GCS.
- **Perimeter & Metadata (`TF-03` / `TF-04`):** Ban `0.0.0.0/0` on management/DB ports, enforce EC2 IMDSv2 (`metadata_options { http_tokens = "required" }`), and require encryption at rest (`encrypted = true`, KMS CMK).
