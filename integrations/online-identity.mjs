/**
 * Narrow online identity profile: operator-pinned discovery endpoints and
 * SPKI fingerprints + local signature verification + RFC7662-style active
 * status/claim matching on every candidate request. No token-directed fetch.
 */
import crypto from 'node:crypto';
import { configuredUrl, requestJson } from './transport.mjs';
import { createJwtIdentityAdapter } from '../.agents/skills/ai-llm-redteam-and-mcp-proxy/assets/jwt-identity-adapter.mjs';
import { McpPolicyProxy } from '../.agents/skills/ai-llm-redteam-and-mcp-proxy/assets/mcp-policy-proxy.mjs';
import audit from '../.agents/mcp/audit-ledger.js';
import approval from '../.agents/mcp/approval.js';

const hex = /^[a-f0-9]{64}$/;
const validCredential = s => typeof s === 'string' && /^[A-Za-z0-9._~-]{1,256}$/.test(s);
export const spkiFingerprint = key => crypto.createHash('sha256').update(key.export({ type: 'spki', format: 'der' })).digest('hex');

function basic(clientId, secret) {
  if (!validCredential(clientId) || !validCredential(secret)) throw new Error('INVALID_CLIENT_CONFIGURATION');
  return 'Basic ' + Buffer.from(clientId + ':' + secret).toString('base64');
}

export async function createOnlineIdentityVerifier({ issuer, audience, discoveryUrl, jwksUrl, introspectionUrl,
  keyPins, allowedClientIds, allowedScopes, introspectionClientId, introspectionSecret, ca } = {}) {
  const origin = configuredUrl(issuer).origin;
  configuredUrl(audience);
  if (!Array.isArray(allowedClientIds) || allowedClientIds.length < 1 || allowedClientIds.length > 100 ||
      !allowedClientIds.every(value => typeof value === 'string' && /^[A-Za-z0-9._~:@/-]{1,128}$/.test(value)) ||
      !Array.isArray(allowedScopes) || allowedScopes.length < 1 || allowedScopes.length > 100 ||
      !allowedScopes.every(value => typeof value === 'string' && /^[!#-\[\]-~]{1,128}$/.test(value)))
    throw new Error('INVALID_IDENTITY_CONFIGURATION');
  for (const endpoint of [discoveryUrl, jwksUrl, introspectionUrl]) {
    if (configuredUrl(endpoint).origin !== origin) throw new Error('ISSUER_ENDPOINT_MISMATCH');
  }
  if (!Array.isArray(keyPins) || keyPins.length < 1 || keyPins.length > 32 ||
      keyPins.some(p => !p || typeof p.kid !== 'string' || !/^[A-Za-z0-9._-]{1,128}$/.test(p.kid) ||
        !['RS256', 'EdDSA'].includes(p.alg) || typeof p.sha256 !== 'string' || !hex.test(p.sha256)) ||
      new Set(keyPins.map(p => p.kid)).size !== keyPins.length) throw new Error('INVALID_KEY_PINS');
  // Capture config before network operations so a caller cannot mutate trust
  // inputs while discovery is in progress.
  const pins = keyPins.map(p => ({ ...p }));
  const clients = [...allowedClientIds], scopes = [...allowedScopes];
  const authorization = basic(introspectionClientId, introspectionSecret);
  const metadata = await requestJson(discoveryUrl, { ca });
  if (metadata?.issuer !== issuer || metadata.jwks_uri !== jwksUrl ||
      metadata.introspection_endpoint !== introspectionUrl) throw new Error('DISCOVERY_MISMATCH');
  const jwks = await requestJson(jwksUrl, { ca });
  if (!Array.isArray(jwks?.keys) || jwks.keys.length === 0 || jwks.keys.length > 64 ||
      jwks.keys.some(k => !k || typeof k !== 'object' || typeof k.kid !== 'string') ||
      new Set(jwks.keys.map(k => k.kid)).size !== jwks.keys.length) throw new Error('INVALID_JWKS');
  const keys = pins.map(pin => {
    const jwk = jwks.keys.find(k => k.kid === pin.kid);
    if (!jwk || jwk.alg !== pin.alg || jwk.use !== 'sig' ||
        ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'].some(field => Object.hasOwn(jwk, field)) ||
        (jwk.key_ops !== undefined && (!Array.isArray(jwk.key_ops) || jwk.key_ops.length !== 1 || jwk.key_ops[0] !== 'verify')))
      throw new Error('JWKS_KEY_MISMATCH');
    if (pin.alg === 'RS256' ? jwk.kty !== 'RSA' : jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519')
      throw new Error('JWKS_KEY_MISMATCH');
    const key = crypto.createPublicKey({ key: jwk, format: 'jwk' });
    if (spkiFingerprint(key) !== pin.sha256) throw new Error('JWKS_PIN_MISMATCH');
    return { kid: pin.kid, alg: pin.alg, publicKey: key };
  });
  const verifyLocal = createJwtIdentityAdapter({ issuer, audience, keys, allowedClientIds: clients, allowedScopes: scopes });
  return async function authenticate(token) {
    const local = verifyLocal(token);
    if (!local) return null;
    try {
      const status = await requestJson(introspectionUrl, {
        ca, method: 'POST', headers: { Authorization: authorization, 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ token, token_type_hint: 'access_token' }).toString()
      });
      const remoteScopes = typeof status?.scope === 'string' ? status.scope.split(' ').sort() : [];
      const aud = status?.aud;
      if (status?.active !== true || status.iss !== issuer ||
          !(aud === audience || Array.isArray(aud) && aud.length === 1 && aud[0] === audience) ||
          status.client_id !== local.clientId || status.sub !== local.sub || status.jti !== local.tokenId ||
          status.exp !== local.exp / 1000 || local.exp <= Date.now() ||
          JSON.stringify(remoteScopes) !== JSON.stringify([...local.scopes].sort())) return null;
      return local;
    } catch { return null; }
  };
}

/** A transport-bound active check is made before every policy decision. The
 * transient synchronous identity exists only during that exact invocation;
 * the trusted host never exposes the underlying proxy to callers. */
export function createOnlineAuditedPreflight({ authenticate, proxyOptions, ledger, checkpoint } = {}) {
  if (typeof authenticate !== 'function' || !ledger || !proxyOptions) throw new Error('INVALID_ONLINE_PREFLIGHT');
  let current = null;
  const proxy = new McpPolicyProxy({ ...proxyOptions,
    authenticate: token => current && current.token === token ? current.identity : null });
  const audited = audit.createAuditedPreflight({ proxy, ledger, checkpoint });
  return Object.freeze({
    async evaluateCall(input) {
      let request;
      try {
        if (!input || typeof input.toolName !== 'string' || input.toolName.length > 128) throw new Error('INVALID_REQUEST');
        const json = approval.canonicalJson(input.args ?? {});
        if (json.length > 16_384) throw new Error('INVALID_REQUEST');
        request = { authToken: typeof input.authToken === 'string' && input.authToken.length <= 8192 ? input.authToken : null,
          toolName: input.toolName, args: JSON.parse(json) };
      } catch { request = { authToken: null, toolName: '', args: {} }; }
      let identity = null;
      try { identity = request.authToken && await authenticate(request.authToken); } catch { /* fail closed */ }
      // There is no await between setting and clearing this synchronous context.
      // Even a signed access token never conveys human provenance.
      current = { token: request.authToken, identity: identity ? { ...identity, sourceTrust: 'external_data' } : null };
      try { return audited.evaluateCall(request); } finally { current = null; }
    },
    get checkpoint() { return audited.checkpoint; }
  });
}
