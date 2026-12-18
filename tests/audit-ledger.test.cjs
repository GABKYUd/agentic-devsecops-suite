'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { createAuditLedger, createAuditedPreflight } = require('../.agents/mcp/audit-ledger.js');
const platform = { skip: process.platform === 'win32' };

function fixture(t) {
  const directory = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'agentic-audit-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const config = { directory, ledgerId: crypto.randomUUID(), key: crypto.randomBytes(32) };
  const file = path.join(directory, 'events.ndjson');
  const ledger = createAuditLedger(config);
  return { ledger, config, file };
}
function event(overrides = {}) {
  return { event_id: crypto.randomUUID(), event_type: 'mcp_preflight', decision: 'denied',
    reason: 'OAUTH_401_REQUIRED', registry_sha256: 'a'.repeat(64), ...overrides };
}

test('authenticated audit chain verifies across fresh ledger instance and checkpoint', platform, t => {
  const f = fixture(t);
  const first = f.ledger.append(event());
  const last = f.ledger.append(event({ decision: 'allowed', reason: 'ALLOWED' }), first);
  const fresh = createAuditLedger(f.config).verify(first);
  assert.deepEqual(fresh.checkpoint, last);
  assert.equal(fresh.records.length, 2);
  assert.equal(fs.statSync(f.file).mode & 0o077, 0);
});

test('editing, reordering, wrong key and partial final line all deny verification', platform, t => {
  const f = fixture(t);
  f.ledger.append(event());
  f.ledger.append(event());
  const original = fs.readFileSync(f.file, 'utf8');
  for (const modified of [
    original.replace('OAUTH_401_REQUIRED', 'INSUFFICIENT_SCOPE'),
    original.trim().split('\n').reverse().join('\n') + '\n',
    original.slice(0, -1)
  ]) {
    fs.writeFileSync(f.file, modified);
    assert.throws(() => f.ledger.verify(), /AUDIT_CHAIN_INVALID/);
  }
  fs.writeFileSync(f.file, original);
  assert.throws(() => createAuditLedger({ ...f.config, key: crypto.randomBytes(32) }).verify(), /AUDIT_CHAIN_INVALID/);
});

test('externally retained checkpoint detects suffix truncation or missing ledger', platform, t => {
  const f = fixture(t);
  f.ledger.append(event());
  const checkpoint = f.ledger.append(event());
  const original = fs.readFileSync(f.file, 'utf8');
  fs.writeFileSync(f.file, original.split('\n')[0] + '\n');
  assert.throws(() => f.ledger.verify(checkpoint), /AUDIT_CHECKPOINT_MISMATCH/);
  fs.unlinkSync(f.file);
  assert.throws(() => f.ledger.verify(checkpoint), /AUDIT_CHECKPOINT_MISMATCH/);
});

test('protected storage, explicit schema, concurrent lock and exact checkpoint fail closed', platform, t => {
  const f = fixture(t);
  assert.throws(() => f.ledger.append(event({ token: 'sentinel' })), /INVALID_AUDIT_EVENT/);
  assert.throws(() => f.ledger.append(event({ reason: 'private-fixture-value' })), /INVALID_AUDIT_EVENT/);
  assert.throws(() => f.ledger.append(event({ event_id: [crypto.randomUUID()] })), /INVALID_AUDIT_EVENT/);
  fs.writeFileSync(path.join(f.config.directory, 'append.lock'), '', { mode: 0o600 });
  assert.throws(() => f.ledger.append(event()), /AUDIT_LOCK_UNAVAILABLE/);
  fs.unlinkSync(path.join(f.config.directory, 'append.lock'));
  fs.chmodSync(f.config.directory, 0o755);
  assert.throws(() => f.ledger.append(event()), /AUDIT_STORAGE_UNSAFE/);
  fs.chmodSync(f.config.directory, 0o700);
  fs.symlinkSync('/dev/null', f.file);
  assert.throws(() => f.ledger.append(event()));
});

test('audited preflight records minimal allow/deny evidence and fails closed without durable append', platform, t => {
  const f = fixture(t);
  const proxy = { pinnedHash: 'b'.repeat(64), evaluateCall: input => input.authToken === 'fixture-allow' ?
    { allowed: true, code: 'ALLOWED', decision_type: 'PREFLIGHT_ONLY', raw: 'never-record' } :
    { allowed: false, code: 'OAUTH_401_REQUIRED' } };
  const audited = createAuditedPreflight({ proxy, ledger: f.ledger });
  const success = audited.evaluateCall({ authToken: 'fixture-allow', args: { secret: 'never-record' } });
  assert.equal(success.allowed, true);
  assert.equal(audited.evaluateCall({ authToken: 'raw-denied-token' }).allowed, false);
  const raw = fs.readFileSync(f.file, 'utf8');
  for (const privateValue of ['fixture-allow', 'never-record', 'raw-denied-token']) assert.ok(!raw.includes(privateValue));
  assert.equal(f.ledger.verify(audited.checkpoint).records.length, 2);
  fs.writeFileSync(path.join(f.config.directory, 'append.lock'), '', { mode: 0o600 });
  assert.deepEqual(audited.evaluateCall({ authToken: 'fixture-allow' }), { allowed: false, code: 'AUDIT_UNAVAILABLE' });
});
