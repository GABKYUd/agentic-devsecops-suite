/**
 * Offline JWT access-token verification for the reference MCP preflight.
 * Narrow, zero-dependency profile informed by RFC 8725 and RFC 9068.
 * The operator supplies verified issuer keys via trusted configuration;
 * no token-controlled discovery, fetching, issuance or tool dispatch.
 */
import crypto from 'node:crypto';
import { TextDecoder } from 'node:util';

const MAX_TOKEN_CHARS = 8192;
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const id = value => typeof value === 'string' && /^[A-Za-z0-9._~:@/-]{1,128}$/.test(value);
const kid = value => typeof value === 'string' && /^[A-Za-z0-9._-]{1,128}$/.test(value);
const scope = value => typeof value === 'string' && /^[!#-\[\]-~]{1,128}$/.test(value);
const validTime = value => Number.isSafeInteger(value) && value >= 0 && value <= Math.floor(Number.MAX_SAFE_INTEGER / 1000);

function httpsIdentifier(value) {
  if (typeof value !== 'string' || value.length > 2048 || !value.startsWith('https://')) return false;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && !url.username && !url.password && !url.search && !url.hash &&
      // Allow only canonical URL text, treating an omitted terminal slash as exact configuration.
      (url.href === value || url.href === value + '/');
  } catch { return false; }
}

function decodeSegment(segment) {
  if (!/^[A-Za-z0-9_-]+$/.test(segment)) throw new Error('INVALID_TOKEN');
  const bytes = Buffer.from(segment, 'base64url');
  if (bytes.toString('base64url') !== segment) throw new Error('INVALID_TOKEN');
  return bytes;
}

// JSON.parse uses the last occurrence of duplicate member names. Reject them
// before consuming claims so upstream and downstream parsers cannot disagree.
function parseFlatObject(bytes) {
  const json = decoder.decode(bytes);
  const obj = JSON.parse(json);
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) throw new Error('INVALID_TOKEN');
  const seen = new Set();
  for (const match of json.matchAll(/"(?:[^"\\]|\\.)*"/gs)) {
    if (!/^\s*:/.test(json.slice(match.index + match[0].length))) continue;
    const name = JSON.parse(match[0]);
    if (seen.has(name)) throw new Error('INVALID_TOKEN');
    seen.add(name);
  }
  for (const v of Object.values(obj)) {
    // This profile supports flat primitive claims and arrays of strings only.
    if (Array.isArray(v) ? !v.every(x => typeof x === 'string') : v !== null && typeof v === 'object') {
      throw new Error('INVALID_TOKEN');
    }
  }
  return obj;
}

/**
 * Configure from an operator-controlled process, not request or agent inputs.
 * Keys must be an explicitly allowed public SPKI PEM or public KeyObject.
 * The returned function always classifies bearer-token traffic as external_data:
 * verified authentication is not verified human instruction provenance.
 */
export function createJwtIdentityAdapter({ issuer, audience, keys, allowedClientIds, allowedScopes, maxLifetimeSeconds = 900 } = {}) {
  if (!httpsIdentifier(issuer) || !httpsIdentifier(audience) ||
      !Array.isArray(keys) || keys.length === 0 || keys.length > 32 ||
      !Array.isArray(allowedClientIds) || allowedClientIds.length === 0 ||
      allowedClientIds.length > 100 || !allowedClientIds.every(id) ||
      !Array.isArray(allowedScopes) || allowedScopes.length === 0 ||
      allowedScopes.length > 100 || !allowedScopes.every(scope) ||
      !Number.isSafeInteger(maxLifetimeSeconds) || maxLifetimeSeconds < 1 || maxLifetimeSeconds > 3600) {
    throw new Error('INVALID_IDENTITY_CONFIGURATION');
  }

  const clients = new Set(allowedClientIds);
  const permittedScopes = new Set(allowedScopes);
  const trustedKeys = new Map();
  for (const entry of keys) {
    if (!entry || !kid(entry.kid) || trustedKeys.has(entry.kid) || !['RS256', 'EdDSA'].includes(entry.alg)) {
      throw new Error('INVALID_IDENTITY_KEY');
    }
    let key;
    if (entry.publicKey instanceof crypto.KeyObject && entry.publicKey.type === 'public') {
      key = entry.publicKey;
    } else if (typeof entry.publicKey === 'string' && entry.publicKey.length <= 8192 &&
        /^-----BEGIN PUBLIC KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END PUBLIC KEY-----\s*$/.test(entry.publicKey)) {
      key = crypto.createPublicKey(entry.publicKey);
    } else {
      throw new Error('PUBLIC_KEY_REQUIRED');
    }
    if (entry.alg === 'EdDSA' ? key.asymmetricKeyType !== 'ed25519' :
        key.asymmetricKeyType !== 'rsa' || key.asymmetricKeyDetails.modulusLength < 2048 ||
        key.asymmetricKeyDetails.modulusLength > 4096) {
      throw new Error('INVALID_IDENTITY_KEY');
    }
    trustedKeys.set(entry.kid, Object.freeze({ alg: entry.alg, key }));
  }

  return function authenticate(token) {
    // All malformed/unauthorized credentials have the same return shape.
    // Never log or return the token or raw claims on failure.
    try {
      if (typeof token !== 'string' || token.length > MAX_TOKEN_CHARS) return null;
      const parts = token.split('.');
      if (parts.length !== 3) return null;
      const [encodedHeader, encodedClaims, encodedSignature] = parts;
      const header = parseFlatObject(decodeSegment(encodedHeader));
      if (Object.keys(header).length !== 3 ||
          !Object.hasOwn(header, 'typ') || !Object.hasOwn(header, 'alg') || !Object.hasOwn(header, 'kid') ||
          !['at+jwt', 'application/at+jwt'].includes(typeof header.typ === 'string' ? header.typ.toLowerCase() : '') ||
          !kid(header.kid)) return null;
      // No remote key hints, critical extensions or algorithm selected by the token.
      const selected = trustedKeys.get(header.kid);
      if (!selected || selected.alg !== header.alg) return null;
      const signature = decodeSegment(encodedSignature);
      const expectedLength = selected.alg === 'EdDSA' ? 64 : Math.ceil(selected.key.asymmetricKeyDetails.modulusLength / 8);
      if (signature.length !== expectedLength) return null;
      const signed = Buffer.from(encodedHeader + '.' + encodedClaims, 'ascii');
      if (!crypto.verify(selected.alg === 'EdDSA' ? null : 'RSA-SHA256', signed, selected.key, signature)) return null;
      const claims = parseFlatObject(decodeSegment(encodedClaims));
      // Sender-constrained/delegated tokens need a different verifier.
      if (['cnf', 'act', 'may_act', 'authorization_details'].some(name => Object.hasOwn(claims, name))) return null;
      const now = Math.floor(Date.now() / 1000);
      const value = name => Object.hasOwn(claims, name) ? claims[name] : undefined;
      const aud = value('aud');
      const expires = value('exp'), issued = value('iat'), notBefore = value('nbf');
      if (value('iss') !== issuer ||
          !(aud === audience || (Array.isArray(aud) && aud.length === 1 && aud[0] === audience)) ||
          !id(value('sub')) || !id(value('sid')) || !id(value('jti')) ||
          !clients.has(value('client_id')) ||
          !validTime(issued) || !validTime(expires) || issued > now || expires <= now ||
          expires <= issued || expires - issued > maxLifetimeSeconds ||
          (Object.hasOwn(claims, 'nbf') && (!validTime(notBefore) || notBefore > now || notBefore >= expires))) return null;
      const scopeClaim = value('scope');
      if (typeof scopeClaim !== 'string' || scopeClaim.length > 1024) return null;
      const scopes = scopeClaim.split(' ');
      if (!scopes.every(x => scope(x) && permittedScopes.has(x)) || scopes.length !== new Set(scopes).size) return null;
      // Keep the circuit breaker stable across refreshed tokens for the same
      // issuer/client/session. Never use caller-provided provenance or session data.
      const sessionId = crypto.createHash('sha256').update(JSON.stringify([issuer, value('client_id'), value('sid')])).digest('hex');
      return Object.freeze({
        iss: issuer, aud: audience, sub: value('sub'), clientId: value('client_id'), tokenId: value('jti'), sessionId, exp: expires * 1000,
        scopes: Object.freeze(scopes), sourceTrust: 'external_data', passthrough: false
      });
    } catch { return null; }
  };
}
