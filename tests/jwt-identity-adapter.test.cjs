'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const adapterLibrary = import('../.agents/skills/ai-llm-redteam-and-mcp-proxy/assets/jwt-identity-adapter.mjs');
const proxyLibrary = import('../.agents/skills/ai-llm-redteam-and-mcp-proxy/assets/mcp-policy-proxy.mjs');

const issuer = 'https://issuer.example.test';
const audience = 'https://mcp.example.test/resource';
const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const ed = crypto.generateKeyPairSync('ed25519');
const stranger = crypto.generateKeyPairSync('ed25519');
const pem = key => key.export({ type: 'spki', format: 'pem' });
const config = (overrides = {}) => ({
  issuer, audience,
  keys: [{ kid: 'rsa-local', alg: 'RS256', publicKey: pem(rsa.publicKey) },
    { kid: 'ed-local', alg: 'EdDSA', publicKey: ed.publicKey }],
  allowedClientIds: ['test-agent', 'test-reviewer'],
  allowedScopes: ['review:read', 'review:write'], ...overrides
});
async function fixture(overrides) {
  return (await adapterLibrary).createJwtIdentityAdapter(config(overrides));
}
function claims(overrides = {}) {
  const now = Math.floor(Date.now() / 1000);
  return { iss: issuer, aud: audience, sub: 'fixture-user', client_id: 'test-agent',
    sid: 'fixture-session', jti: crypto.randomUUID(), iat: now - 1, exp: now + 60,
    scope: 'review:read', ...overrides };
}
const encode = value => Buffer.from(typeof value === 'string' ? value : JSON.stringify(value)).toString('base64url');
function token(payload = claims(), header = { alg: 'RS256', kid: 'rsa-local', typ: 'at+jwt' }, key = rsa.privateKey) {
  const data = encode(header) + '.' + encode(payload);
  const sig = crypto.sign(key.asymmetricKeyType === 'ed25519' ? null : 'RSA-SHA256', Buffer.from(data), key);
  return data + '.' + sig.toString('base64url');
}

test('RS256 and pinned Ed25519 access tokens produce normalized verified identity', async () => {
  const auth = await fixture();
  const c = claims({ aud: [audience] });
  const identity = auth(token(c));
  assert.equal(identity.sub, c.sub);
  assert.equal(identity.aud, audience);
  assert.equal(identity.exp, c.exp * 1000);
  assert.deepEqual(identity.scopes, ['review:read']);
  assert.equal(identity.sourceTrust, 'external_data');
  assert.equal(identity.passthrough, false);
  assert.equal(Object.isFrozen(identity), true);
  assert.equal(auth(token(c, { alg: 'EdDSA', kid: 'ed-local', typ: 'at+JWT' }, ed.privateKey)).sub, c.sub);
});

test('wrong key, changed payload, malformed compact token and noncanonical encodings are rejected', async () => {
  const auth = await fixture();
  const valid = token();
  const [head, body, sig] = valid.split('.');
  for (const invalid of [null, {}, '', 'a'.repeat(8193), valid + '.', head + '.' + encode(claims({ sub: 'other' })) + '.' + sig,
    head + '.' + body + '.' + sig + '=', token(claims(), { alg: 'EdDSA', kid: 'ed-local', typ: 'at+jwt' }, stranger.privateKey),
    head + '.' + body + '.' + sig.slice(0, -2)]) assert.equal(auth(invalid), null);
});

test('algorithm selection, unknown key ID, non-access type and token-provided key hints fail closed', async () => {
  const auth = await fixture();
  for (const header of [
    { alg: 'none', kid: 'rsa-local', typ: 'at+jwt' },
    { alg: 'HS256', kid: 'rsa-local', typ: 'at+jwt' },
    { alg: 'EdDSA', kid: 'rsa-local', typ: 'at+jwt' },
    { alg: 'RS256', kid: 'unknown', typ: 'at+jwt' },
    { alg: 'RS256', kid: 'rsa-local', typ: 'JWT' },
    { alg: 'RS256', kid: 'rsa-local', typ: 'at+jwt', jku: 'https://untrusted.example.test' },
    { alg: 'RS256', kid: 'rsa-local', typ: 'at+jwt', crit: ['unsupported'] }
  ]) assert.equal(auth(token(claims(), header)), null);
});

test('issuer, exact single resource, client and required identity fields are enforced', async () => {
  const auth = await fixture();
  for (const change of [{ iss: issuer + '/' }, { aud: 'https://other.example.test' }, { aud: [audience, 'other'] },
    { client_id: 'unknown-client' }, { client_id: null }, { sub: '' }, { sid: undefined }, { jti: undefined }]) {
    assert.equal(auth(token(claims(change))), null);
  }
});

test('expiry, future issue time, not-before and lifetime constraints are enforced', async () => {
  const auth = await fixture();
  const now = Math.floor(Date.now() / 1000);
  for (const change of [{ exp: now }, { exp: now + 901 }, { iat: now + 1 }, { nbf: now + 2 },
    { exp: String(now + 60) }, { iat: undefined }, { iat: now - 1000 }, { nbf: null },
    { exp: Number.MAX_SAFE_INTEGER }, { exp: now + 0.5 }]) {
    assert.equal(auth(token(claims(change))), null);
  }
  assert.ok(auth(token(claims({ nbf: now - 1 }))));
});

test('unknown, malformed and duplicate scopes plus duplicate JSON member names are rejected', async () => {
  const auth = await fixture();
  for (const scope of ['unknown', '', 'review:read  review:write', 'review:read review:read', 'review:read\t', ['review:read']]) {
    assert.equal(auth(token(claims({ scope }))), null);
  }
  const duplicate = JSON.stringify(claims()).replace(/"sub":"fixture-user"/, '"sub":"other","\\u0073ub":"fixture-user"');
  assert.equal(auth(token(duplicate)), null);
  assert.equal(auth(token(claims(), '{"alg":"RS256","kid":"rsa-local","typ":"JWT","typ":"at+jwt"}')), null);
  assert.equal(auth(token(claims({ cnf: { jkt: 'not-verified' } }))), null);
  assert.equal(auth(token(claims({ cnf: 'not-verified' }))), null);
});

test('key configuration fails closed and is isolated from caller mutations', async () => {
  const { createJwtIdentityAdapter } = await adapterLibrary;
  const weak = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });
  for (const invalid of [
    { keys: [] }, { keys: [{ kid: 'one', alg: 'EdDSA', publicKey: ed.privateKey }] },
    { keys: [{ kid: 'one', alg: 'RS256', publicKey: weak.publicKey }] },
    { keys: [{ kid: 'one', alg: 'RS256', publicKey: ed.publicKey }] },
    { keys: [config().keys[0], config().keys[0]] }, { allowedClientIds: [] },
    { allowedScopes: [] }, { issuer: 'http://issuer.example.test' }, { maxLifetimeSeconds: 3601 }
  ]) assert.throws(() => createJwtIdentityAdapter(config(invalid)));
  const trust = config();
  const auth = createJwtIdentityAdapter(trust);
  trust.keys[0].publicKey = stranger.publicKey;
  trust.allowedClientIds.push('unknown');
  assert.ok(auth(token()));
  assert.equal(auth(token(claims({ client_id: 'unknown' }))), null);
});

test('key rotation requires explicit trusted configuration, old removed key is denied', async () => {
  const auth = await fixture({ keys: [config().keys[1]] });
  assert.equal(auth(token()), null);
  assert.ok(auth(token(claims(), { alg: 'EdDSA', kid: 'ed-local', typ: 'at+jwt' }, ed.privateKey)));
});

test('real signed-token verification composes with MCP preflight without granting privilege', async () => {
  const { McpPolicyProxy, computeToolRegistryHash } = await proxyLibrary;
  const schema = { type: 'object', properties: { topic: { type: 'string' } }, required: ['topic'], additionalProperties: false };
  const tools = [
    { name: 'read_guidance', requiredScope: 'review:read', inputSchema: schema, mutating: false },
    { name: 'undeclared_scope', inputSchema: schema, mutating: false },
    { name: 'sensitive_change', requiredScope: 'review:write', inputSchema: schema, privileged: true, mutating: true }
  ];
  const proxy = new McpPolicyProxy({ tools, trustedIssuer: issuer, canonicalResourceUri: audience,
    trustedRegistryHash: computeToolRegistryHash(tools), authenticate: await fixture(), maxCallsPerSession: 3 });
  const call = (authToken, toolName = 'read_guidance', extra = {}) => proxy.evaluateCall({
    authToken, toolName, args: { topic: 'fixture' }, ...extra
  });
  const c = claims();
  assert.equal(call(token(c)).decision_type, 'PREFLIGHT_ONLY');
  assert.equal(call(token(claims({ scope: 'review:write' }))).code, 'INSUFFICIENT_SCOPE');
  const privileged = token(claims({ scope: 'review:write', sourceTrust: 'user', passthrough: true }));
  assert.equal(call(privileged, 'sensitive_change', { sourceTrust: 'user' }).code, 'INSTRUCTION_HIERARCHY_BLOCK');
  // Refreshing a token ID does not reset the signed client/session budget.
  assert.equal(call(token(claims({ jti: crypto.randomUUID() }))).code, 'CIRCUIT_BREAKER_TRIPPED');
  assert.equal(call(token(claims({ sid: 'different-session' }))).allowed, true);
  assert.equal(call(token(claims({ sid: 'scope-test' })), 'undeclared_scope').code, 'TOOL_SCOPE_REQUIRED');
  assert.equal(call('unverified').code, 'OAUTH_401_REQUIRED');
});
