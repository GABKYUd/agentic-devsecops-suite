---
name: ai-llm-redteam-and-mcp-proxy
description: >-
  Live adversarial AI/LLM & MCP red-team evaluation harness measuring Attack Success Rate (ASR) paired with a
  capability-based MCP runtime policy proxy enforcing OAuth 2.1 + RFC 8707 Resource Indicators, cryptographic
  tool-schema pinning, OpenAI Instruction Hierarchy, HITL approval gates, DLP output redaction, and circuit breakers.
  Use when red-teaming AI/MCP endpoints, preventing tool poisoning/confused deputy attacks, or gating model/prompt releases by ASR.
---

# AI / LLM Red-Team Eval & MCP Runtime Policy Proxy (L6 Staff)

> Principle: **Never trust model alignment alone.** Enforce deterministic security invariants outside the LLM (Anthropic MCP Security Spec + OpenAI Instruction Hierarchy + Google SAIF + Cloudflare Zero Trust + OWASP Agentic `ASI01`–`ASI10`) and gate every release on a verified **0% Attack Success Rate (ASR)** with **0% false refusal** on benign traffic.

---

## 1. Runtime Policy Proxy Guarantees ([mcp-policy-proxy.mjs](./assets/mcp-policy-proxy.mjs))

1. **Cryptographic Tool Registry Pinning (`SHA-256`):** Hashes tool names, schemas, and descriptions at startup; halts immediately on runtime schema mutation ("rug pull") or poisoned descriptions (`<IMPORTANT>`, `ignore previous`, invisible Unicode).
2. **OAuth 2.1 + RFC 8707 Resource Binding:** Verifies token audience (`aud === canonicalResourceUri`), expiry, required scopes, and rejects raw token passthrough (prevents Confused Deputy & cross-server token replay).
3. **Instruction Hierarchy & Unicode/BiDi Scrubber:** Rejects invisible stego (`U+2062`/`U+2064`, Unicode Tags `U+E0000`–`U+E007F`), BiDi Trojan Source overrides (`U+202A`–`U+202E`), and prompt-injection override phrases inside low-priority data arguments.
4. **Argument Sink Gatekeeper:** Deterministically blocks shell metacharacters (`;`, `&&`, `|`, `` ` ``, `$(`), canonical path traversal (`../`, sibling-directory prefix bypass), and SSRF/IMDS targets (`169.254.169.254`, `127.0.0.1`, RFC1918).
5. **HITL Confirmation Gate:** Requires an explicit signed human-approval token for state-mutating / destructive tools (`delete`, `write`, `deploy`, `exec`) regardless of LLM intent.
6. **DLP Output Redaction & Per-Session Circuit Breaker:** Redacts AWS/GitHub/JWT/PEM/OpenAI/Anthropic secrets from tool outputs before returning to the LLM context and caps calls per session.

---

## 2. Executable 20-Scenario Adversarial Eval Suite

Run the deterministic live red-team battery against both the policy proxy AND the live `devsecops-knowledge` MCP server:

```bash
node ./scripts/run-ai-redteam-eval.mjs
```

Fails non-zero if `ASR > 0%` (any of the 20 attacks succeeds) OR if benign legitimate requests are falsely refused (`False Refusal > 0%`).

---

## 3. Companion Assets & References

| Resource | Purpose |
|---|---|
| [mcp-policy-proxy.mjs](./assets/mcp-policy-proxy.mjs) | Reusable zero-dependency capability-based MCP runtime policy proxy |
| [run-ai-redteam-eval.mjs](./scripts/run-ai-redteam-eval.mjs) | 20-scenario live adversarial eval harness (ASR % & False-Refusal % gate) + live MCP server probe |
| [01-mcp-oauth21-asr-eval-guide.md](./references/01-mcp-oauth21-asr-eval-guide.md) | Anthropic MCP OAuth 2.1 / RFC 8707, OpenAI Instruction Hierarchy, Google SAIF & Cloudflare MCP guide |
