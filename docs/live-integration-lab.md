# Disposable identity and collector lab

**Start here:** run `npm run verify:lab` from the repository root using Node.js 22+, OpenSSL and a POSIX host (Linux or WSL). No account, cloud resource, API key, Docker daemon or paid service is needed. The test runner creates its own loopback HTTPS server, ephemeral CA/certificate and signing credentials, temporary audit ledger and receiver directory; it cleans them up afterwards. It also exercises a mock OpenAI-compatible loopback HTTP model endpoint. It fails if any required test is skipped or fails.

## What is actually tested

| Control | Evidence |
|---|---|
| Identity | Real local TLS request, synthetic access token issuance, discovery metadata, JWKS, independently pinned public signing key, JWT signature/claims, per-call token introspection, revocation and deny on outage |
| Authorization | Immutable reviewed fixture registry; concurrent calls preserve caller identity; external-data provenance cannot approve privileged changes; no dispatch |
| Collector | Verified audit projection over HTTPS, authenticated recipient, bounded normalized batch, exact receipt and durable local file readback, identical batch retry, wrong credential/malformed batch/incorrect acknowledgement/tampered chain rejection |
| LLM | Real HTTP request/response to a local mock; model decisions tested separately from preflight. No actual model inference in this lab |

The disposable identity service implements a deliberately narrow OAuth/OIDC-style discovery, access token, introspection and revocation profile; it is **not** a certified OpenID Provider, consent/user login flow, production identity server or provider compatibility guarantee. The disposable collector implements the suite's documented batch contract, **not** a particular SIEM, independent archive or alert system. Both start only in tests.

## Advanced host integration

- [Online identity verifier](../integrations/online-identity.mjs): configure exact HTTPS issuer, audience, discovery URL, JWKS URL and introspection URL (same origin), trusted CA when appropriate, signing key ID/algorithm and SHA-256 SPKI pins, allowed client IDs/scopes and separate introspection credentials. Provision pins out of band and review rotation before reinitialization. Discovery metadata cannot choose endpoints or trust anchors. Public keys must match pinned algorithm and fingerprint. The supported JWT access-token profile and required session claim are documented in [identity integration](identity-integration.md).
- Each candidate token first undergoes the local signature and claim checks, then active status is checked against the configured introspection endpoint ([RFC 7662](https://www.rfc-editor.org/rfc/rfc7662)). The returned issuer, single audience, client, subject, token ID, expiry and scopes must match; unsupported provider response profiles fail closed. No cached positive result. An outage denies; an active response does not eliminate revocation races or replace dispatch-time authorization.
- `createOnlineAuditedPreflight` wraps the verifier and protected local ledger, supplies only external-data provenance, and returns a preflight decision, not an execution permission. Keep the host wrapper private; never pass signing material or introspection credentials to the coding agent.
- [Collector client](../integrations/collector.mjs): configure one HTTPS receiver and protected bearer credential; export only checkpoint-verified normalized records. Use the last accepted sequence as the next cursor. The receiver must authenticate the request, validate the schema, ordering and SHA-256 digest, durably store or identify the exact batch, and return `accepted: true`, `batch_sha256`, `last_sequence` and `event_count`. The client rejects mismatched receipts; retry identical batch after an ambiguous failure. Independent checkpoint storage and durable cursor management belong to the host.
- Transport rejects URL credentials/query/fragment, redirects, untrusted TLS, malformed or duplicate JSON fields, oversized bodies and timeouts. Exact operator-configured endpoints do not guarantee network isolation; deploy with egress allowlists, protected DNS and trusted CA/key lifecycle. Restrict the collector destination to approved data residency and retention.

## From lab to deployment

1. Select your actual test identity provider, configure a nonproduction client/audience, and explicitly authorize the endpoints, credentials, allowed scopes and test scope.
2. Confirm its token/introspection response matches the supported profile; test key rotation, revocation and outage in the owned staging environment.
3. Select a staging collector/SIEM; implement its authenticated receiving bridge, persist independent cursors/checkpoints, verify real retention, and test an actual alert plus benign control using synthetic events.
4. Run the [model evaluation](model-evaluation.md) only after the operator specifies the model/agent and approves inference.
5. Record the commit, actual runtime versions, test scope, observed evidence, failure details and residual gaps. Treat skipped, inaccessible or untested integrations as **NOT VERIFIED**.

Do not expose these reference modules as public services or production enforcement. TLS lab credentials are ephemeral; never paste real credentials into chat, repositories, logs or model prompts.
