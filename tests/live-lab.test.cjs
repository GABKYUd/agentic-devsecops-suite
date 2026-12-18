'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const path = require('node:path');
const fs = require('node:fs');
const { createAuditLedger } = require('../.agents/mcp/audit-ledger.js');
const modules = Promise.all([
  import('./helpers/disposable-lab.mjs'),
  import('../integrations/transport.mjs'),
  import('../integrations/online-identity.mjs'),
  import('../integrations/collector.mjs'),
  import('../.agents/skills/ai-llm-redteam-and-mcp-proxy/assets/mcp-policy-proxy.mjs')
]);
const posix = { skip: process.platform === 'win32' };

async function issue(lab, requestJson, scope = 'review:read') {
  const res = await requestJson(lab.issuer + '/token', { ca: lab.ca, method: 'POST',
    headers: { Authorization: lab.basic, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'client_credentials', scope }).toString() });
  assert.equal(res.token_type, 'Bearer');
  return res.access_token;
}
async function fixture(t) {
  const [{ startDisposableLab }, { requestJson }, { createOnlineIdentityVerifier, createOnlineAuditedPreflight }, { createCollectorClient }, { computeToolRegistryHash }] = await modules;
  const lab = await startDisposableLab(t);
  const authenticate = await createOnlineIdentityVerifier(lab.identityConfig);
  const schema = { type: 'object', properties: { topic: { type: 'string' } }, required: ['topic'], additionalProperties: false };
  const tools = [{ name: 'read_guidance', requiredScope: 'review:read', inputSchema: schema, mutating: false },
    { name: 'privileged_change', requiredScope: 'review:write', inputSchema: schema, mutating: true, privileged: true }];
  const directory = path.join(lab.directory, 'ledger');
  fs.mkdirSync(directory, { mode: 0o700 });
  const ledger = createAuditLedger({ directory, ledgerId: crypto.randomUUID(), key: crypto.randomBytes(32) });
  const gate = createOnlineAuditedPreflight({ authenticate, ledger, proxyOptions: {
    tools, trustedRegistryHash: computeToolRegistryHash(tools), trustedIssuer: lab.issuer, canonicalResourceUri: lab.audience
  } });
  const call = (authToken, toolName = 'read_guidance') => gate.evaluateCall({ authToken, toolName, args: { topic: 'private-fixture-text' } });
  const exportCheckpoint = createCollectorClient({ endpoint: lab.issuer + '/collect', authSecret: lab.collectorSecret, ca: lab.ca });
  return { lab, gate, ledger, requestJson, authenticate, call, exportCheckpoint, directory };
}

test('disposable TLS issuer: real token acquisition, discovery/JWKS pin, active check, revocation and no cached allow', posix, async t => {
  const f = await fixture(t);
  const token = await issue(f.lab, f.requestJson);
  assert.ok((await f.authenticate(token))?.sourceTrust === 'external_data');
  assert.equal((await f.call(token)).decision_type, 'PREFLIGHT_ONLY');
  const before = f.lab.introspections;
  await f.requestJson(f.lab.issuer + '/revoke', { ca: f.lab.ca, method: 'POST',
    headers: { Authorization: f.lab.basic, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ token }).toString() });
  assert.equal((await f.call(token)).code, 'OAUTH_401_REQUIRED');
  assert.equal(f.lab.introspections, before + 1);
});

test('TLS, configured issuer/key trust, response mismatch and introspection outage fail closed', posix, async t => {
  const [{ startDisposableLab }, { requestJson }, { createOnlineIdentityVerifier }] = await modules;
  const lab = await startDisposableLab(t);
  await assert.rejects(requestJson(lab.issuer + '/jwks'), /INTEGRATION_REQUEST_FAILED/); // unknown CA
  await assert.rejects(createOnlineIdentityVerifier({ ...lab.identityConfig, jwksUrl: 'https://untrusted.example.test/jwks' }), /ISSUER_ENDPOINT_MISMATCH/);
  lab.metadataMismatch = true;
  await assert.rejects(createOnlineIdentityVerifier(lab.identityConfig), /DISCOVERY_MISMATCH/);
  lab.metadataMismatch = false; lab.badJwks = true;
  await assert.rejects(createOnlineIdentityVerifier(lab.identityConfig), /JWKS_KEY_MISMATCH/);
  lab.badJwks = false;
  await assert.rejects(createOnlineIdentityVerifier({ ...lab.identityConfig, keyPins: [{ ...lab.keyPin, sha256: 'a'.repeat(64) }] }), /JWKS_PIN_MISMATCH/);
  const check = await createOnlineIdentityVerifier(lab.identityConfig);
  const token = await issue(lab, requestJson);
  lab.introspectionMismatch = true;
  assert.equal(await check(token), null);
  lab.introspectionMismatch = false; lab.introspectionUnavailable = true;
  assert.equal(await check(token), null);
});

test('concurrent online calls preserve exact identity and durable collector receipt; no private inputs exported', posix, async t => {
  const f = await fixture(t);
  const read = await issue(f.lab, f.requestJson), write = await issue(f.lab, f.requestJson, 'review:write');
  const results = await Promise.all([f.call(read), f.call(write, 'privileged_change'), f.call('not-valid'), f.call(write)]);
  assert.equal(results[0].allowed, true);
  assert.equal(results[1].code, 'INSTRUCTION_HIERARCHY_BLOCK');
  assert.equal(results[2].code, 'OAUTH_401_REQUIRED');
  assert.equal(results[3].code, 'INSUFFICIENT_SCOPE');
  const checkpoint = f.gate.checkpoint;
  assert.equal(checkpoint.sequence, 4);
  const receipt = await f.exportCheckpoint(f.ledger, checkpoint);
  assert.equal(receipt.event_count, 4);
  assert.equal(receipt.external_siem_verified, false);
  const files = fs.readdirSync(f.lab.sink);
  assert.equal(files.length, 1);
  const received = fs.readFileSync(path.join(f.lab.sink, files[0]), 'utf8');
  const batch = JSON.parse(received);
  assert.deepEqual(batch.events.map(x => x.decision).sort(), ['allowed', 'denied', 'denied', 'denied']);
  for (const value of [read, write, f.lab.clientSecret, f.lab.collectorSecret, 'private-fixture-text', 'fixture-principal']) assert.ok(!received.includes(value));
  assert.deepEqual(await f.exportCheckpoint(f.ledger, checkpoint), receipt); // idempotent retry
  assert.equal(fs.readdirSync(f.lab.sink).length, 1);
  f.lab.collectorBadAck = true;
  await assert.rejects(f.exportCheckpoint(f.ledger, checkpoint), /COLLECTOR_ACK_MISMATCH/);
  // Collector cannot accept a malformed batch or incorrect credential.
  await assert.rejects(f.requestJson(f.lab.issuer + '/collect', { ca: f.lab.ca, method: 'POST',
    headers: { Authorization: 'Bearer wrong-fixture-secret', 'Content-Type': 'application/json' }, body: '{}' }), /INTEGRATION_REQUEST_FAILED/);
  await assert.rejects(f.requestJson(f.lab.issuer + '/collect', { ca: f.lab.ca, method: 'POST',
    headers: { Authorization: 'Bearer ' + f.lab.collectorSecret, 'Content-Type': 'application/json' }, body: '{}' }), /INTEGRATION_REQUEST_FAILED/);
  // A tampered chain must never be projected or sent.
  const file = path.join(f.directory, 'events.ndjson');
  fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replace('ALLOWED', 'OTHER_DENIAL'));
  await assert.rejects(f.exportCheckpoint(f.ledger, checkpoint), /AUDIT_CHAIN_INVALID/);
  assert.equal(fs.readdirSync(f.lab.sink).length, 1);
});

test('transport rejects duplicate JSON members and noncanonical/remote plaintext endpoints', async () => {
  const [, { parseJsonStrict, configuredUrl }] = await modules;
  assert.throws(() => parseJsonStrict(Buffer.from('{"keys":[{"kid":"a","\\u006bid":"b"}]}')), /INVALID_JSON_RESPONSE/);
  assert.deepEqual(parseJsonStrict(Buffer.from('{"keys":[{"kid":"a"},{"kid":"b"}]}')).keys.map(x => x.kid), ['a', 'b']);
  assert.throws(() => configuredUrl('http://example.test:80/x', { localHttp: true }), /INVALID_ENDPOINT/);
  assert.throws(() => configuredUrl('https://example.test/x?secret=fixture'), /INVALID_ENDPOINT/);
});
