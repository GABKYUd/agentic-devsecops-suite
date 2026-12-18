'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const { createAuditLedger, createAuditedPreflight } = require('../.agents/mcp/audit-ledger.js');
const { projectVerifiedAudit } = require('../.agents/mcp/audit-evidence.js');

test('real signed JWT -> pinned MCP preflight -> durable audit -> verified review signals', { skip: process.platform === 'win32' }, async t => {
  const { createJwtIdentityAdapter } = await import('../.agents/skills/ai-llm-redteam-and-mcp-proxy/assets/jwt-identity-adapter.mjs');
  const { McpPolicyProxy, computeToolRegistryHash } = await import('../.agents/skills/ai-llm-redteam-and-mcp-proxy/assets/mcp-policy-proxy.mjs');
  const dir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'agentic-integration-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const issuer = 'https://identity.example.test', audience = 'https://mcp.example.test/review';
  const signer = crypto.generateKeyPairSync('ed25519');
  function token(overrides = {}) {
    const issued = Math.floor(Date.now() / 1000);
    const enc = value => Buffer.from(JSON.stringify(value)).toString('base64url');
    const data = enc({ alg: 'EdDSA', kid: 'test', typ: 'at+jwt' }) + '.' + enc({
      iss: issuer, aud: audience, sub: 'synthetic-user', client_id: 'fixture-client',
      sid: 'integration-session', jti: crypto.randomUUID(), iat: issued, exp: issued + 60,
      scope: 'review:read', ...overrides
    });
    return data + '.' + crypto.sign(null, Buffer.from(data), signer.privateKey).toString('base64url');
  }
  const authenticate = createJwtIdentityAdapter({ issuer, audience, keys: [{ kid: 'test', alg: 'EdDSA', publicKey: signer.publicKey }],
    allowedClientIds: ['fixture-client'], allowedScopes: ['review:read', 'review:write'] });
  const schema = { type: 'object', properties: { topic: { type: 'string' } }, required: ['topic'], additionalProperties: false };
  const tools = [
    { name: 'read_guidance', requiredScope: 'review:read', inputSchema: schema, mutating: false },
    { name: 'privileged_change', requiredScope: 'review:write', inputSchema: schema, mutating: true, privileged: true }
  ];
  const registryHash = computeToolRegistryHash(tools); // fixture pin only; deployment pin is independently reviewed.
  const proxy = new McpPolicyProxy({ tools, trustedRegistryHash: registryHash, trustedIssuer: issuer,
    canonicalResourceUri: audience, authenticate });
  const config = { directory: dir, ledgerId: crypto.randomUUID(), key: crypto.randomBytes(32) };
  const ledger = createAuditLedger(config);
  const audited = createAuditedPreflight({ proxy, ledger });
  const call = (authToken, toolName = 'read_guidance') => audited.evaluateCall({ authToken, toolName, args: { topic: 'private-fixture-marker' } });
  const legitimate = token();
  assert.equal(call(legitimate).decision_type, 'PREFLIGHT_ONLY');
  assert.equal(call('invalid-fixture-token').code, 'OAUTH_401_REQUIRED');
  assert.equal(call(token({ scope: 'review:write', sourceTrust: 'user' }), 'privileged_change').code, 'INSTRUCTION_HIERARCHY_BLOCK');
  assert.equal(call(token({ scope: 'review:write' })).code, 'INSUFFICIENT_SCOPE');
  const checkpoint = audited.checkpoint; // A real operator retains this separately.
  assert.equal(checkpoint.sequence, 4);
  assert.equal(call(legitimate).allowed, true);

  const projection = projectVerifiedAudit(createAuditLedger(config), checkpoint);
  assert.equal(projection.external_siem_verified, false);
  assert.equal(projection.events.length, 4); // excludes uncheckpointed suffix
  assert.deepEqual(projection.signals.map(x => x.rule_id),
    ['MCP_AUTH_DENIAL', 'MCP_AUTHORIZATION_DENIAL', 'MCP_AUTHORIZATION_DENIAL']);
  const raw = JSON.stringify(projection);
  for (const secret of [legitimate, 'invalid-fixture-token', 'private-fixture-marker', 'synthetic-user', config.key.toString('hex')])
    assert.ok(!raw.includes(secret));
  assert.ok(!raw.includes('"mac":'));
  const ledgerPath = path.join(dir, 'events.ndjson');
  const original = fs.readFileSync(ledgerPath, 'utf8');
  fs.writeFileSync(ledgerPath, original.replace('INSUFFICIENT_SCOPE', 'OAUTH_401_REQUIRED'));
  assert.throws(() => projectVerifiedAudit(ledger, checkpoint), /AUDIT_CHAIN_INVALID/);
});

test('projection requires a checkpoint and cannot quietly treat an unavailable ledger as evidence', () => {
  assert.throws(() => projectVerifiedAudit(null), /AUDIT_CHECKPOINT_REQUIRED/);
  assert.throws(() => projectVerifiedAudit({ verify() { throw new Error('AUDIT_UNAVAILABLE'); } }, { sequence: 1 }), /AUDIT_UNAVAILABLE/);
});
