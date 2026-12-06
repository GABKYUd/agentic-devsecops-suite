# L6 Staff Threat Modeling & Security ADR Guide

## 1. Security Architecture Decision Record (ADR) Template
Every new service, AI agent, MCP server, or cloud boundary MUST record:
1. **Context & Data Classification:** Public / Internal / Confidential / Restricted (PII, credentials, financial).
2. **Trust Boundaries:** Explicit boundary crossings (Internet → Edge/WAF → App → DB/KMS; User → LLM → Deterministic Policy Proxy → MCP Tool).
3. **Threats & Mitigations:** Each STRIDE / MITRE ATT&CK / OWASP `ASI01`–`ASI10` threat paired with an architectural invariant (not a manual checklist).
4. **Verification Test:** Exact automated test or CI gate proving the mitigation cannot silently regress.
5. **Residual Risk & Owner/SLA:** Any accepted risk recorded in `exceptions.json` with `owner` and `expiry_utc`.

## 2. Big-Tech Architectural Invariants ("Guardrails Over Gates")
- **Google SAIF + SLSA:** Models, containers, and dependencies carry immutable digests (`@sha256:`), SBOMs, and signed provenance verified at admission.
- **OpenAI Instruction Hierarchy:** Never rely on prompt wording alone; enforce tool bounds deterministically outside the LLM.
- **Anthropic MCP & Cloudflare Zero Trust:** Remote MCP endpoints enforce OAuth 2.1 + PKCE + RFC 8707 `resource` binding, zero token passthrough, cryptographic tool-schema pinning, and HITL gates for state-mutating actions.
