'use strict';
// Single local host ledger, authenticated hash chain + externally retained
// checkpoint. Not a replacement for remote immutable storage or key custody.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { canonicalJson } = require('./approval.js');
const MAX_LEDGER_BYTES = 4 * 1024 * 1024;
const GENESIS = '0'.repeat(64);
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HEX = /^[0-9a-f]{64}$/;
const allowedCodes = new Set([
  'ALLOWED', 'TRUSTED_REGISTRY_REQUIRED', 'TRUSTED_AUTH_ADAPTER_REQUIRED',
  'OAUTH_401_REQUIRED', 'RFC8707_AUDIENCE_MISMATCH', 'OAUTH_TOKEN_EXPIRED',
  'TOKEN_PASSTHROUGH_BLOCKED', 'CIRCUIT_BREAKER_TRIPPED', 'SESSION_CAPACITY_REACHED',
  'UNKNOWN_TOOL', 'TOOL_SCOPE_REQUIRED', 'INSUFFICIENT_SCOPE', 'INSTRUCTION_HIERARCHY_BLOCK',
  'INVALID_ARGUMENTS', 'INVALID_TOOL_ARGUMENTS', 'UNICODE_STEGO_BLOCKED', 'PROMPT_INJECTION_BLOCKED',
  'COMMAND_INJECTION_BLOCKED', 'PATH_TRAVERSAL_BLOCKED', 'PATH_UNAVAILABLE', 'INVALID_URL_BLOCKED',
  'SSRF_NON_HTTPS_BLOCKED', 'SSRF_PRIVATE_OR_IMDS_BLOCKED', 'HTTP_HOST_NOT_ALLOWED',
  'HITL_APPROVAL_REQUIRED', 'APPROVAL_SCOPE_MISMATCH', 'APPROVAL_REPLAYED',
  'APPROVAL_DENIED', 'POLICY_ERROR', 'OTHER_DENIAL'
]);
const exact = (obj, keys) => obj && typeof obj === 'object' && !Array.isArray(obj) &&
  Object.keys(obj).sort().join(',') === [...keys].sort().join(',');
const eventFields = ['event_id', 'event_type', 'decision', 'reason', 'registry_sha256'];

function validEvent(event) {
  return exact(event, eventFields) && typeof event.event_id === 'string' && UUID.test(event.event_id) &&
    event.event_type === 'mcp_preflight' && ['allowed', 'denied'].includes(event.decision) &&
    allowedCodes.has(event.reason) && (event.decision === 'allowed') === (event.reason === 'ALLOWED') &&
    (event.registry_sha256 === null || typeof event.registry_sha256 === 'string' && HEX.test(event.registry_sha256));
}

function safeDir(directory) {
  if (typeof directory !== 'string' || !path.isAbsolute(directory) ||
      fs.realpathSync(directory) !== directory) throw new Error('AUDIT_STORAGE_UNSAFE');
  const stat = fs.lstatSync(directory);
  if (!stat.isDirectory() || stat.isSymbolicLink() ||
      process.platform !== 'win32' && ((stat.mode & 0o077) !== 0 || stat.uid !== process.getuid())) {
    throw new Error('AUDIT_STORAGE_UNSAFE');
  }
}
function safeFile(fd) {
  const st = fs.fstatSync(fd);
  if (!st.isFile() || st.nlink !== 1 ||
      process.platform !== 'win32' && ((st.mode & 0o077) !== 0 || st.uid !== process.getuid()) ||
      st.size > MAX_LEDGER_BYTES) throw new Error('AUDIT_STORAGE_UNSAFE');
  return st;
}

function createAuditLedger({ directory, ledgerId, key } = {}) {
  if (process.platform === 'win32') throw new Error('AUDIT_PLATFORM_UNSUPPORTED');
  if (typeof ledgerId !== 'string' || !UUID.test(ledgerId) || !Buffer.isBuffer(key) ||
      key.length < 32 || key.length > 64) throw new Error('INVALID_AUDIT_CONFIG');
  safeDir(directory);
  const secret = Buffer.from(key);
  const file = path.join(directory, 'events.ndjson');
  const lock = path.join(directory, 'append.lock');
  const mac = record => crypto.createHmac('sha256', secret).update(canonicalJson(record)).digest('hex');
  const same = (left, right) => typeof left === 'string' && HEX.test(left) &&
    typeof right === 'string' && HEX.test(right) &&
    crypto.timingSafeEqual(Buffer.from(left, 'hex'), Buffer.from(right, 'hex'));
  const checkpointShape = point => exact(point, ['ledger_id', 'sequence', 'head']) &&
    point.ledger_id === ledgerId && Number.isSafeInteger(point.sequence) && point.sequence >= 0 && typeof point.head === 'string' && HEX.test(point.head);
  const noFollow = fs.constants.O_NOFOLLOW || 0;
  const syncDirectory = () => {
    const dirfd = fs.openSync(directory, fs.constants.O_RDONLY);
    try { fs.fsyncSync(dirfd); } finally { fs.closeSync(dirfd); }
  };

  function readVerified(checkpoint) {
    let text = '';
    try {
      const fd = fs.openSync(file, fs.constants.O_RDONLY | noFollow);
      try {
        safeFile(fd);
        text = fs.readFileSync(fd, 'utf8');
      } finally { fs.closeSync(fd); }
    } catch (err) {
      if (err.code !== 'ENOENT') throw err;
    }
    if (Buffer.byteLength(text) > MAX_LEDGER_BYTES || text && !text.endsWith('\n')) throw new Error('AUDIT_CHAIN_INVALID');
    let previous = GENESIS;
    const records = [];
    for (const line of text ? text.slice(0, -1).split('\n') : []) {
      let envelope;
      try { envelope = JSON.parse(line); } catch { throw new Error('AUDIT_CHAIN_INVALID'); }
      if (!exact(envelope, ['record', 'mac']) || !exact(envelope.record, ['ledger_id', 'sequence', 'previous', 'time', 'event']) ||
          envelope.record.ledger_id !== ledgerId || envelope.record.sequence !== records.length + 1 ||
          envelope.record.previous !== previous || typeof envelope.record.time !== 'string' ||
          !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(envelope.record.time) ||
          !validEvent(envelope.record.event) || !same(envelope.mac, mac(envelope.record)) ||
          canonicalJson(envelope) !== line) throw new Error('AUDIT_CHAIN_INVALID');
      previous = envelope.mac;
      records.push(envelope);
    }
    if (checkpoint !== undefined) {
      if (!checkpointShape(checkpoint) || checkpoint.sequence > records.length ||
          !same(checkpoint.head, checkpoint.sequence === 0 ? GENESIS : records[checkpoint.sequence - 1].mac))
        throw new Error('AUDIT_CHECKPOINT_MISMATCH');
    }
    return { records, checkpoint: { ledger_id: ledgerId, sequence: records.length, head: previous } };
  }

  function locked(callback) {
    safeDir(directory);
    let fd;
    try { fd = fs.openSync(lock, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | noFollow, 0o600); }
    catch { throw new Error('AUDIT_LOCK_UNAVAILABLE'); }
    try { return callback(); }
    finally { fs.closeSync(fd); fs.unlinkSync(lock); syncDirectory(); }
  }

  return Object.freeze({
    verify(checkpoint) { return locked(() => readVerified(checkpoint)); },
    append(event, checkpoint) {
      if (!validEvent(event)) throw new Error('INVALID_AUDIT_EVENT');
      return locked(() => {
        const state = readVerified(checkpoint);
        const record = { ledger_id: ledgerId, sequence: state.checkpoint.sequence + 1,
          previous: state.checkpoint.head, time: new Date().toISOString(), event: JSON.parse(canonicalJson(event)) };
        const envelope = { record, mac: mac(record) };
        const line = canonicalJson(envelope) + '\n';
        const fd = fs.openSync(file, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_APPEND | noFollow, 0o600);
        try {
          const st = safeFile(fd);
          if (st.size + Buffer.byteLength(line) > MAX_LEDGER_BYTES) throw new Error('AUDIT_CAPACITY_REACHED');
          fs.writeFileSync(fd, line, 'utf8');
          fs.fsyncSync(fd);
        } finally { fs.closeSync(fd); }
        syncDirectory();
        return { ledger_id: ledgerId, sequence: record.sequence, head: envelope.mac };
      });
    }
  });
}

/** Trusted host wrapper: no raw token, args, output, principal or receipt enters log. */
function createAuditedPreflight({ proxy, ledger, checkpoint } = {}) {
  if (!proxy || typeof proxy.evaluateCall !== 'function' || !ledger || typeof ledger.append !== 'function')
    throw new Error('INVALID_AUDITED_PREFLIGHT');
  let last = checkpoint;
  return Object.freeze({
    evaluateCall(request) {
      let result;
      try { result = proxy.evaluateCall(request); } catch { result = { allowed: false, code: 'POLICY_ERROR' }; }
      const allowed = result?.allowed === true && result?.code === 'ALLOWED' && result?.decision_type === 'PREFLIGHT_ONLY';
      const code = allowed ? 'ALLOWED' : allowedCodes.has(result?.code) && result.code !== 'ALLOWED' ? result.code : 'OTHER_DENIAL';
      const event = { event_id: crypto.randomUUID(), event_type: 'mcp_preflight',
        decision: allowed ? 'allowed' : 'denied', reason: code,
        registry_sha256: typeof proxy.pinnedHash === 'string' && HEX.test(proxy.pinnedHash) ? proxy.pinnedHash : null };
      try { last = ledger.append(event, last); }
      catch { return { allowed: false, code: 'AUDIT_UNAVAILABLE' }; }
      return allowed ? { allowed: true, code, decision_type: 'PREFLIGHT_ONLY', event_id: event.event_id } :
        { allowed: false, code, event_id: event.event_id };
    },
    get checkpoint() { return last ? { ...last } : undefined; }
  });
}

module.exports = { createAuditLedger, createAuditedPreflight, isValidAuditEvent: validEvent };
