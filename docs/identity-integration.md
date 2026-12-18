# Trusted identity adapter — offline verified access tokens

## Begin here

If you are new to the suite, **nothing changes**: the stdio knowledge server and local test suite still work without an account, issuer, credentials, or extra dependency.

The optional [JWT identity adapter](../.agents/skills/ai-llm-redteam-and-mcp-proxy/assets/jwt-identity-adapter.mjs) connects the existing MCP policy preflight to cryptographically verified access tokens. Run the local integration tests:

```bash
npm run test:identity
```

Tests generate ephemeral asymmetric keys and signed synthetic access tokens in memory. No network, actual identity-provider account, production credentials, tool execution or token issuance service is involved.

## How it works

```mermaid
flowchart LR
    A[Untrusted compact access token] --> B[Strict header and signature checks]
    B --> C[Issuer, resource, client, scope and time checks]
    C --> D[Verified identity: external_data]
    D --> E[Independently pinned MCP policy preflight]
    E --> F[Allowed / denied decision only]
    F -. host independently enforces .-> G[Optional separate execution boundary]
    H[Operator-pinned public keys] --> B
```

Signing proves that the trusted issuer signed these claims. It does not prove that the model's current instructions originate from a human. All bearer-token calls remain classified as `external_data`; any privileged or mutating preflight is denied. The policy preflight also denies missing tool scopes.

## Supported narrow token profile

This is a restrictive offline resource-server reference, not a general-purpose JOSE library, OAuth authorization server or complete RFC 9068 implementation. It follows selected verification principles in [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725.html) and [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068.html).

| Field | Policy |
|---|---|
| JWS format | Compact three-part, canonical unpadded base64url; UTF-8 JSON; max 8,192 characters |
| Header | Only `alg`, `kid`, and `typ`; type explicitly indicates JWT access token |
| Signature | Pinned RS256 public RSA key (2,048–4,096 bits) or EdDSA/Ed25519 key, tied to exact key ID |
| `iss`, `aud` | Match exact trusted HTTPS issuer and one resource (string or singleton array) |
| `sub`, `client_id`, `sid`, `jti` | Required bounded ASCII identifiers; client must be allowlisted; session ID is a deliberately required deployment-specific issuer claim |
| `iat`, `exp`, optional `nbf` | Integer Unix seconds, current synchronized clock; default maximum 15-minute lifetime, configurable up to 60 minutes |
| `scope` | Space-separated nonempty, distinct scopes from operator allowlist; tool must declare exact required scope |
| Delegation / sender constraints | Reject `cnf`, `act`, `may_act`, `authorization_details`; these require another integration profile |

The profile deliberately rejects unknown JOSE header fields, duplicate JSON members, nested claims, unknown scopes, multiple audiences, non-access token types, and unconfigured clients. Do not change an issuer's tokens blindly to fit this profile. A deployment whose identity provider issues another JWT profile or opaque credentials needs an independently reviewed alternative verifier.

## Optional operator integration

Use a trusted launcher or service. Pin issuer public keys obtained and verified independently from the issuer's trusted metadata/key-management process. For a real deployment, provision the issuer URL, expected resource, client IDs, scope allowlist, key ID and key material as protected application configuration. Never fetch a key URL from an incoming token. Keep private keys with the issuer; do not put them in the agent workspace.

Illustrative host-side construction for a **review-only** tool registry:

```js
import { readFileSync } from 'node:fs';
import { createJwtIdentityAdapter } from './.agents/skills/ai-llm-redteam-and-mcp-proxy/assets/jwt-identity-adapter.mjs';
import { McpPolicyProxy } from './.agents/skills/ai-llm-redteam-and-mcp-proxy/assets/mcp-policy-proxy.mjs';

const issuer = 'https://issuer.example.test';
const resource = 'https://mcp.example.test/resource';
const authenticate = createJwtIdentityAdapter({
  issuer,
  audience: resource,
  keys: [{
    kid: 'reviewed-key-id',
    alg: 'RS256',
    publicKey: readFileSync('/trusted/issuer-public.pem', 'utf8')
  }],
  allowedClientIds: ['review-client'],
  allowedScopes: ['review:read'],
  maxLifetimeSeconds: 900
});

const tools = [{
  name: 'read_guidance',
  requiredScope: 'review:read',
  mutating: false,
  inputSchema: {
    type: 'object', additionalProperties: false,
    properties: { topic: { type: 'string', maxLength: 100 } },
    required: ['topic']
  }
}];

const policy = new McpPolicyProxy({
  canonicalResourceUri: resource,
  trustedIssuer: issuer,
  trustedRegistryHash: readFileSync('/trusted/reviewed-registry.sha256', 'utf8').trim(),
  tools,
  authenticate
});
// Supply an access token only from the trusted transport, not model text.
// policy.evaluateCall({ authToken, toolName: 'read_guidance', args: { topic: 'permissions' } })
// returns a preflight decision, never executes a tool.
```

The example domains are placeholders; no service is started, no key generated for deployment. The expected registry fingerprint must be independently reviewed and protected, not computed from model-supplied metadata at startup. No token is returned to the agent or forwarded to another service by the adapter.

## Operator checklist and remaining gaps

- [ ] Keep issuer keys and registry pin under trusted host control; verify key ownership and provision only public keys.
- [ ] Use independently authorized issuer-issued access tokens, not ID tokens or session cookies. Map the issuer's signed stable session claim and client IDs deliberately.
- [ ] Restrict issuer/client scopes to reviewed read-only tools. Authentication alone never grants permission to run them.
- [ ] Rotate keys through trusted configuration: stage verified new public key IDs, restart/rebuild the adapter, and remove retired keys. Unknown keys deny; do not auto-fetch.
- [ ] Use synchronized clocks and a short token lifetime. This offline verifier has no online revocation or introspection; valid stolen bearer tokens may be reusable until expiry. Session limits are process-local and not a distributed anti-replay system.
- [ ] A production transport must independently enforce TLS, token handling, revocation policy, origin/provenance, rate/size limits, dispatch-time authorization and OS/network isolation. Do not expose the policy library as a network server unchanged.
- [ ] Test against the actual authorized issuer and reviewed deployment before labelling external identity-provider verification as complete. Local signing and verification tests are cryptographic integration evidence, not external IdP validation or OAuth compliance certification. The optional [online verifier and disposable TLS lab](live-integration-lab.md) add pinned discovery/JWKS and per-request introspection with immediate lab revocation checks; a provider must support the exact profile, and staging validation is still required.
