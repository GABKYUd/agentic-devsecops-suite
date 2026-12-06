# OWASP LLM Top 10 (2025), MITRE ATLAS & MCP Hardening Guide

## 1. Core Architectural Guardrails
- **Strict Control vs Data Plane Separation (`AI-LLM01`):** Never interpolate user or web-scraped content into `system` instructions. Wrap untrusted data in structural XML/JSON delimiters and enforce output schemas.
- **Unicode & Invisible Character Normalization (`AI-LLM01-STEGO`):** Strip or reject invisible Tag characters (`U+E0000`–`U+E007F`), invisible math operators (`U+2062`/`U+2064`), and BiDi overrides (`U+202A`–`U+202E`, `U+2066`–`U+2069`) at the API/WAF perimeter before LLM tokenization.
- **Least-Privilege Tool Calling (`AI-LLM02-06`):** Validate every LLM-generated tool argument against strict JSON Schema / allowlists. Never feed raw LLM completions into `exec`, `eval`, SQL strings, or unallowlisted outbound HTTP calls.
- **Safe Model Artifacts (`AI-LLM03`):** Require `safetensors` (or `torch.load(..., weights_only=True)`), forbid `trust_remote_code=True` in production, and verify SHA-256 digests/Cosign signatures before loading weights.
- **MCP Server Hardening (`AI-MCP-01`):** Validate every `tools/call` argument against strict enums/schemas, canonicalize file paths (`path.resolve(root, p).startsWith(root + path.sep)`), never invoke shell interpreters with tool args, and redact secrets in tool responses.
- **Sandboxed Execution (`AI-K8S-01`):** Run code/tool-executing agents in `gvisor`/`kata` microVMs with `automountServiceAccountToken: false` and explicit RFC1918 + `169.254.169.254/32` egress blocks.
