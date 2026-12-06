# Big Tech AI / MCP Runtime Security & ASR Evaluation Guide

## 1. Authoritative Architecture Synthesized
- **Anthropic MCP Security Spec (2025/2026):**
  - Remote HTTP MCP servers enforce **OAuth 2.1 + mandatory PKCE (`S256`)** and **RFC 8707 Resource Indicators** (`resource` URI bound to access token `aud`).
  - Unauthenticated requests return `401 Unauthorized` + `WWW-Authenticate` metadata discovery (RFC 8414 / RFC 9728).
  - Prevent **Tool Poisoning** and **Rug Pulls** via cryptographic SHA-256 pinning of `tools/list` definitions.
  - Eliminate **Token Passthrough** (Confused Deputy): never forward raw client tokens downstream without audience verification and token exchange.
- **OpenAI Instruction Hierarchy (`System/Developer > Authenticated User > External RAG/Tool Data`):**
  - External web/file/RAG/tool text is lowest-priority untrusted data; deterministic policy middleware enforces tool boundaries independently of model reasoning.
- **OWASP Top 10 for Agentic Applications (`ASI01`–`ASI10`):**
  - `ASI01` Agent Goal Hijack, `ASI02` Tool Misuse, `ASI03` Identity & Privilege Abuse, `ASI06` Memory & Context Poisoning.
- **Google SAIF & NIST SP 800-218A:**
  - Continuous red-team evaluation loops measuring **Attack Success Rate (ASR)** in CI alongside model/data provenance.
- **Cloudflare Remote MCP + Zero Trust + AI Gateway:**
  - `@cloudflare/workers-oauth-provider` + `resourceMetadata` + MCP Server Portals + AI Gateway rate-limiting/DLP.
