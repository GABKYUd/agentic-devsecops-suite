'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const approval = require('../.agents/mcp/approval.js');
const library = import('../.agents/skills/ai-llm-redteam-and-mcp-proxy/assets/mcp-policy-proxy.mjs');
const issuer = 'trusted-test-issuer';
const audience = 'https://mcp.example.test';
const subject = 'test-subject';
const schema = key => ({ type: 'object', additionalProperties: false, properties: { [key]: { type: 'string' } }, required: [key] });
function tools() {
  return [
    { name: 'review', kind: 'filesystem', requiredScope: 'review:read', mutating: false, inputSchema: schema('file') },
    { name: 'advisory', kind: 'http', requiredScope: 'review:read', mutating: false, inputSchema: schema('url') },
    { name: 'approve_change', kind: 'db', requiredScope: 'review:write', privileged: true, mutating: true, inputSchema: schema('id') }
  ];
}
async function fixture(t, overrides = {}) {
  const { McpPolicyProxy, computeToolRegistryHash } = await library;
  const dir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'proxy-policy-test-'));
  const root = path.join(dir, 'root'), ledger = path.join(dir, 'ledger');
  fs.mkdirSync(root);
  fs.mkdirSync(ledger, { mode: 0o700 });
  fs.writeFileSync(path.join(root, 'doc.md'), 'fixture');
  fs.writeFileSync(path.join(dir, 'outside.md'), 'fixture');
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const signer = crypto.generateKeyPairSync('ed25519');
  const registry = tools();
  const hash = computeToolRegistryHash(registry);
  const identity = { iss: issuer, aud: audience, sub: subject, sessionId: 'session-1',
    exp: Date.now() + 60_000, scopes: ['review:read', 'review:write'], sourceTrust: 'user', passthrough: false };
  const config = {
    allowedRootDir: root, allowedHttpHosts: ['advisories.example.test'],
    tools: registry, trustedRegistryHash: hash,
    canonicalResourceUri: audience, trustedIssuer: issuer,
    authenticate: token => token === 'verified-opaque-fixture' ? identity : null,
    approvalConfig: { publicKey: signer.publicKey.export({ type: 'spki', format: 'pem' }), ledgerDir: ledger },
    ...overrides
  };
  const proxy = new McpPolicyProxy(config);
  function call(toolName, args, extra = {}) {
    return proxy.evaluateCall({ authToken: 'verified-opaque-fixture', toolName, args, ...extra });
  }
  function receipt(args, overrides = {}) {
    const now = Date.now();
    const claims = {
      version: 1, action: 'mcp-tool-call', audience, subject,
      request_digest: approval.requestDigest({ session_id: identity.sessionId, tool_name: 'approve_change', args, registry_hash: hash }),
      nonce: crypto.randomUUID(), issued_at: now - 10, expires_at: now + 60_000, ...overrides
    };
    return { claims, signature: crypto.sign(null, Buffer.from(approval.canonicalJson(claims)), signer.privateKey).toString('base64url') };
  }
  return { proxy, registry, hash, config, root, dir, identity, call, receipt };
}

test('registry pin includes policy metadata, rejects duplicates and does not use mutated caller objects', async t => {
  const { computeToolRegistryHash } = await library;
  const f = await fixture(t);
  const mutated = tools();
  mutated[2].mutating = false;
  assert.notEqual(computeToolRegistryHash(mutated), f.hash);
  assert.throws(() => f.proxy.registerTools(mutated), /BLOCKED_RUG_PULL/);
  assert.throws(() => computeToolRegistryHash([mutated[0], mutated[0]]), /INVALID_OR_DUPLICATE_TOOL/);
  f.registry[2].mutating = false;
  f.registry[2].privileged = false;
  assert.equal(f.call('approve_change', { id: '1' }).code, 'HITL_APPROVAL_REQUIRED');
});

test('no independent registry pin or authentication adapter means fail closed', async t => {
  const f = await fixture(t, { trustedRegistryHash: undefined });
  assert.equal(f.call('review', { file: 'doc.md' }).code, 'TRUSTED_REGISTRY_REQUIRED');
  const g = await fixture(t, { authenticate: undefined });
  assert.equal(g.call('review', { file: 'doc.md' }).code, 'TRUSTED_AUTH_ADAPTER_REQUIRED');
});

test('caller claim objects, unverified opaque credentials and missing expiry are not accepted', async t => {
  const f = await fixture(t);
  assert.equal(f.call('review', { file: 'doc.md' }, { authToken: f.identity }).code, 'OAUTH_401_REQUIRED');
  assert.equal(f.call('review', { file: 'doc.md' }, { authToken: 'unverified' }).code, 'OAUTH_401_REQUIRED');
  f.identity.exp = undefined;
  assert.equal(f.call('review', { file: 'doc.md' }).code, 'OAUTH_TOKEN_EXPIRED');
});

test('external origin cannot claim user trust and mutating approval is bound to exact arguments', async t => {
  const f = await fixture(t);
  const args = { id: '1' };
  const credential = f.receipt(args);
  f.identity.sourceTrust = 'external_data';
  assert.equal(f.call('approve_change', args, { sourceTrust: 'user', approvalReceipt: credential }).code, 'INSTRUCTION_HIERARCHY_BLOCK');
  f.identity.sourceTrust = 'user';
  assert.equal(f.call('approve_change', { id: '2' }, { approvalReceipt: credential }).code, 'APPROVAL_SCOPE_MISMATCH');
  const ok = f.call('approve_change', args, { approvalReceipt: credential });
  assert.equal(ok.decision_type, 'PREFLIGHT_ONLY');
  assert.equal(f.call('approve_change', args, { approvalReceipt: credential }).code, 'APPROVAL_REPLAYED');
});

test('unknown fields and non-allowlisted hosts are refused; allowed read is preflight only', async t => {
  const f = await fixture(t);
  assert.equal(f.call('review', { file: 'doc.md', extra: 'fixture' }).code, 'INVALID_TOOL_ARGUMENTS');
  assert.equal(f.call('advisory', { url: 'https://other.example.test/' }).code, 'HTTP_HOST_NOT_ALLOWED');
  assert.equal(f.call('advisory', { url: 'https://advisories.example.test/' }).decision_type, 'PREFLIGHT_ONLY');
  assert.equal(f.call('review', { file: 'doc.md' }).allowed, true);
});

test('resolved existing file must remain in root', { skip: process.platform === 'win32' }, async t => {
  const f = await fixture(t);
  fs.symlinkSync(path.join(f.dir, 'outside.md'), path.join(f.root, 'link.md'));
  assert.equal(f.call('review', { file: 'link.md' }).code, 'PATH_TRAVERSAL_BLOCKED');
});
