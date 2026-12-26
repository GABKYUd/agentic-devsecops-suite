---
name: devsecops-compliance-maturity-assessor
description: >-
  Enterprise DevSecOps portfolio maturity and benchmark assessor comparing real repository scan evidence
  against NIST SSDF (SP 800-218), OWASP SAMM v2, SLSA v1.0, NIST SP 800-190, CIS Benchmarks, and OWASP LLM Top 10.
  Use when benchmarking project security posture, measuring DevSecOps working level, or producing executive/audit evidence with zero assumptions.
---

# Enterprise DevSecOps Compliance & Maturity Assessor

> Rule #1: **No Assumptions — Observed Evidence Only.** Maturity levels (`L0`–`L4`) are computed strictly from executed scanner runs, verified schema outputs, and confirmed local/cluster runtime checks. Unverified runtime controls (such as live admission enforcement or signed cluster deploys) are explicitly capped and listed as gaps.

---

## 1. Enterprise Maturity Levels (L0–L4)

| Level | Industry Tier | Evidence Required to Claim Level |
|---|---|---|
| **Level 0** | Ad Hoc | Manual reviews only; no automated checks, root containers, unpinned CI/images |
| **Level 1** | Baseline / Startup | Automated static checks (SAST, L1–L7 manifests, lockfiles, secrets) runnable locally/CI; findings schema-validated |
| **Level 2** | Managed / Enforced (Regulated Enterprise Baseline) | Automated CI blocking gates (SHA-pinned actions, SARIF + SBOM emitted, zero Critical/High static/secret/manifest findings, admission policy + default-deny NetworkPolicy enforced) |
| **Level 3** | Verified / Enterprise Mature (SOC 2 / PCI-DSS / ISO 27001 / Big-Tech Baseline) | Live cryptographic signing & verification (Cosign + SLSA L3 provenance), live cluster PSA `restricted` + admission enforcement, continuous DAST/runtime telemetry (Falco/Tetragon/SIEM), tested backup restores |
| **Level 4** | Adaptive / Big-Tech Paved Road | Automated containment, threat-led purple-team exercises continuously validating SIEM rules, measurable MTTR/SLA KPIs, >90% paved-road adoption |

---

## 2. Executable Workflow

Run the unified read-only portfolio assessor across one or more base repositories:

```bash
node ./scripts/assess-enterprise-maturity.mjs <repo1> <repo2> ... [--json-out report.json]
```

This defaults to local inspection and regression evidence. Explicit `--live` requests optional native/lab evidence; native processes require an independently authorized isolated host and its explicit opt-in. The Kubernetes gate is external and remains unverified by this assessor. Missing CI/test controls cap maturity; local fixtures do not verify production integrations.
1. [container-k8s-hardening](../container-k8s-hardening/SKILL.md) (`audit-l1-l7.mjs`) — Layers L1–L7 + AI manifests with IPv4 CIDR subnet containment math
2. [supply-chain-sbom-governance](../supply-chain-sbom-governance/SKILL.md) (`audit-supply-chain.mjs`) — Lockfiles, lifecycle hooks, secrets + git history, Shannon entropy, expired risk exceptions, licenses & CycloneDX 1.5 SBOM
3. [appsec-sast-semgrep-orchestrator](../appsec-sast-semgrep-orchestrator/SKILL.md) (`run-sast-suite.mjs`) — Calibrated multi-language SAST + intra-file taint + SARIF 2.1.0
4. [ai-llm-secops-guardrails](../ai-llm-secops-guardrails/SKILL.md) (`audit-ai-secops.mjs`) — OWASP LLM/Agentic `ASI01`–`ASI06`, Anthropic MCP OAuth 2.1/RFC 8707/Tool Poisoning, OpenAI Instruction Hierarchy & model loaders
5. [cloud-iac-iam-hardening](../cloud-iac-iam-hardening/SKILL.md) (`audit-cloud-iac.mjs`) — Cloudflare Workers (`wrangler.jsonc`) & Terraform IAM/Storage/IMDSv2
6. [ai-llm-redteam-and-mcp-proxy](../ai-llm-redteam-and-mcp-proxy/SKILL.md) (`run-ai-redteam-eval.mjs`) — 20 deterministic policy fixtures and local MCP registry fingerprint comparison; not live LLM evaluation

---

## 3. Companion Assets & References

| Resource | Purpose |
|---|---|
| [assess-enterprise-maturity.mjs](./scripts/assess-enterprise-maturity.mjs) | Unified A0 portfolio assessor & enterprise benchmark comparator |
| [01-enterprise-maturity-rubric.md](./references/01-enterprise-maturity-rubric.md) | NIST SSDF, OWASP SAMM v2, SLSA v1.0 & CIS scoring rubric |
