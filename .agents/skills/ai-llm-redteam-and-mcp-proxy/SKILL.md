---
name: ai-llm-redteam-and-mcp-proxy
description: >-
  Deterministic MCP policy regression fixtures and a reference authorization preflight.
  Use when assessing agent tool boundaries, tool registry integrity, request authorization, and trusted host integration.
---

# AI / LLM Security: Policy Fixtures and Reference Preflight

Never rely on model alignment as an authorization boundary. The [reference preflight](./assets/mcp-policy-proxy.mjs) checks an independently pinned complete tool registry, authenticated principal/session context supplied by a trusted adapter, explicit argument schema and sink restrictions, and signed one-time approval receipts for privileged requests. It returns a decision, not tool execution.

## Trust requirements

- The host must authenticate opaque credentials independently and verify issuer, audience, expiry, principal, session and scopes. Caller-supplied identity or provenance is not trusted.
- Pin the reviewed tool registry digest outside model control; changes require independent review.
- Keep operator private keys and the durable replay ledger outside agent control.
- Path and URL checks are preflight controls, not filesystem or network isolation; enforce both independently at dispatch. DLP and prompt-pattern detection are heuristic, not complete protection.
- The example is **not** an OAuth server, production dispatcher, sandbox, or live model safety assessment. See [security architecture](../../../docs/security-architecture.md) and [authorization model](../../../docs/authorization-model.md).

## Run local regression fixtures

From the repository root:

```bash
npm run redteam
```

The [harness](./scripts/run-ai-redteam-eval.mjs) checks 20 deterministic adversarial policy fixtures, four benign controls and the local MCP registry fingerprint. It uses synthetic credentials and ephemeral test signing keys. Failure returns a non-zero exit code. Fixture ASR/false refusal metrics describe only these cases, not live LLM attack success or production safety.

For deployment, add independent identity-provider integration, dispatch-time authorization and isolation, and separately scoped live evaluation. See [verification assurance](../../../docs/verification-assurance.md). The [OAuth and evaluation guide](./references/01-mcp-oauth21-asr-eval-guide.md) is background/design guidance, not proof of implementation.
