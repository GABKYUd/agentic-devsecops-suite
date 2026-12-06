---
name: cloud-iac-iam-hardening
description: >-
  Multi-cloud, serverless, and edge IaC security auditing covering Cloudflare Workers (wrangler.jsonc/toml,
  Zero Trust, AI Gateway, remote MCP OAuth 2.1), Terraform/HCL (IAM least privilege, public storage, IMDSv2,
  encryption), and the central SHA-pinned reusable DevSecOps CI paved-road workflow.
  Use when auditing Cloudflare Workers, Terraform IaC, cloud IAM policies, or rolling out reusable CI/CD guardrails.
---

# Cloud, Edge & Serverless IaC Hardening (L6 Paved Road)

> Posture: **A0 Observe (Read-Only)** by default. Covers non-Kubernetes cloud/edge infrastructure (Cloudflare Workers, Terraform/OpenTofu AWS/GCP/Azure) and provides the central reusable `workflow_call` DevSecOps CI paved road.

---

## 1. Control Coverage (Cloudflare Zero Trust + CIS Cloud + SLSA v1.0)

| Control ID | Target | Standard | What It Validates |
|---|---|---|---|
| `CF-01` | `wrangler.jsonc` / `.toml` | Cloudflare Security / NIST SSDF | No hardcoded tokens/passwords/secrets in plain `vars` (must use `wrangler secret put`) |
| `CF-02` | `wrangler.jsonc` / `.toml` | Cloudflare Workers SSRF Defense | `global_fetch_strictly_public` flag when Workers perform outbound `fetch()` calls |
| `CF-03` | `wrangler.jsonc` / `.toml` | Cloudflare Workers Best Practices | `observability.enabled: true` **AND** `observability.traces.enabled: true` (top-level alone does not enable traces), `limits.cpu_ms`, prefer `wrangler.jsonc` |
| `CF-04` | Remote MCP & Zero Trust | Anthropic MCP / Cloudflare One | `@cloudflare/workers-oauth-provider` + RFC 8707 `resourceMetadata`, Cloudflare AI Gateway, reusable Access policies (`/access/policies`), and **Service Auth** policies for service tokens |
| `CF-05` | Workers Runtime Code | Cloudflare `workers-best-practices` | Bans `ctx.passThroughOnException()` fail-open handling, bans `Math.random()` for tokens/secrets (use Web Crypto), enforces `crypto.subtle.timingSafeEqual()` with SHA-256 pre-hash |
| `TF-01` | Terraform `*.tf` | CIS AWS/GCP/Azure IAM | Bans wildcard `Action = "*"` / `Resource = "*"` / overly broad admin bindings |
| `TF-02` | Terraform `*.tf` | CIS Storage | Bans `acl = "public-read"`, `block_public_acls = false`, and GCS `allUsers` |
| `TF-03` | Terraform `*.tf` | CIS Network | Bans `0.0.0.0/0` ingress on SSH (`22`), RDP (`3389`), and database ports (`5432`, `3306`, `27017`, `6379`) |
| `TF-04` | Terraform `*.tf` | AWS IMDSv2 / Encryption | Requires `http_tokens = "required"` (blocks IMDSv1) and rejects `encrypted = false` / `storage_encrypted = false` |

---

## 2. Executable Workflow

```bash
node ./scripts/audit-cloud-iac.mjs <repo-path> --format text
```

To onboard any repository onto the central L6 SHA-pinned CI paved road (with `npm ci --ignore-scripts`, CycloneDX 1.5 SBOM, SARIF 2.1.0 upload, Trivy, Cosign keyless signing, and SLSA v1.0 provenance), reuse [reusable-devsecops-paved-road.yml](./assets/reusable-devsecops-paved-road.yml).

---

## 3. Companion Assets & References

| Resource | Purpose |
|---|---|
| [audit-cloud-iac.mjs](./scripts/audit-cloud-iac.mjs) | Zero-dependency A0 auditor for Cloudflare `wrangler.jsonc`/`.toml` & Terraform `*.tf` |
| [reusable-devsecops-paved-road.yml](./assets/reusable-devsecops-paved-road.yml) | Central L6 SHA-pinned `workflow_call` CI template (SBOM + SARIF + Trivy + Cosign + SLSA L3) |
| [exceptions.schema.json](./assets/exceptions.schema.json) | Time-boxed risk-exceptions-as-code JSON Schema (`owner` + `expiry_utc`) |
| [01-cloudflare-terraform-zero-trust.md](./references/01-cloudflare-terraform-zero-trust.md) | Cloudflare Workers/Zero Trust/MCP Portals/AI Gateway & Terraform IAM hardening guide |
