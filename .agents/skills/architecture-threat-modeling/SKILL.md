---
name: architecture-threat-modeling
description: >-
  Staff/Principal design-time threat modeling and Security ADR generator combining STRIDE, MITRE ATT&CK,
  MITRE ATLAS, Google SAIF, OpenAI Instruction Hierarchy, OWASP Agentic Top 10 (ASI01-ASI10), and NIST SP 800-218A.
  Use when designing architectures, auditing trust boundaries, writing Security ADRs, or mapping threats to regression tests before coding.
---

# Architecture Threat Modeling & Security ADRs (L6 Staff)

> Principle: **Prevent entire vulnerability classes at design time.** A Staff Security Architect models trust boundaries, data flows, privilege separation, and blast radius *before* shipping code — and maps every threat directly to an automated guardrail or regression test.

---

## 1. Integrated Big-Tech Threat Modeling Frameworks

| Framework | Source | What It Governs |
|---|---|---|
| **STRIDE** | Microsoft SDL | Spoofing, Tampering, Repudiation, Information Disclosure, DoS, Elevation of Privilege across every trust boundary |
| **Google SAIF** | Google | 6 elements: strong foundations, AI-extended detection/response, automated defenses, harmonized platform controls, continuous eval loops, cascading business-risk context |
| **Instruction Hierarchy** | OpenAI | Strict privilege tiers: `System/Developer (High) > Authenticated User (Medium) > External RAG/Web/Tool Data (Low)` enforced by deterministic middleware |
| **OWASP Agentic Top 10** | OWASP (`ASI01`–`ASI10`) | `ASI01` Goal Hijack, `ASI02` Tool Misuse, `ASI03` Identity/Privilege Abuse, `ASI06` Memory/Context Poisoning |
| **NIST SP 800-218A** | NIST SSDF GenAI | Model weights, datasets, prompts, and training/eval pipelines treated as versioned, signed software artifacts |
| **Anthropic MCP Security** | Anthropic | OAuth 2.1 + PKCE, RFC 8707 Resource Indicators, Confused Deputy prevention, Cryptographic Tool Pinning, HITL gates |

---

## 2. Executable Workflow

Auto-discover a repository's real architecture surface (APIs, DBs, Docker/K8s, Cloudflare Workers, CI/CD, AI/LLM clients, MCP servers) and generate an evidence-based Threat Model & Trust-Boundary Mermaid diagram:

```bash
node ./scripts/generate-threat-model.mjs <repo-path> [--out threat-model.md]
```

Then validate every identified control automatically via [devsecops-compliance-maturity-assessor](../devsecops-compliance-maturity-assessor/SKILL.md).

---

## 3. Companion Assets & References

| Resource | Purpose |
|---|---|
| [generate-threat-model.mjs](./scripts/generate-threat-model.mjs) | Zero-dependency A0 architecture surface mapper & STRIDE/ATLAS/SAIF Threat Model + ADR generator |
| [01-stride-atlas-saif-guide.md](./references/01-stride-atlas-saif-guide.md) | L6 Staff Threat Modeling, Security ADR template & residual risk register guide |
