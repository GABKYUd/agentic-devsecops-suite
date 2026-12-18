'use strict';

// Authorization receipts are issued outside of the agent process. This module
// only verifies them and records their one-time consumption; it never signs.
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const MAX_TTL_MS = 5 * 60 * 1000;
const CLAIM_FIELDS = ['action', 'audience', 'expires_at', 'issued_at', 'nonce', 'request_digest', 'subject', 'version'];
const HEX64 = /^[a-f0-9]{64}$/;
const PLAN_AUDIENCE = 'devsecops-local-validation-plan/v1';
const FINDING_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;

function canonicalJson(value, depth = 0) {
  if (depth > 32) throw new Error('JSON depth exceeds limit');
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number' && Number.isFinite(value)) return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(v => canonicalJson(v, depth + 1)).join(',') + ']';
  if (value && typeof value === 'object' && [Object.prototype, null].includes(Object.getPrototypeOf(value))) {
    return '{' + Object.keys(value).sort().map(k => JSON.stringify(k) + ':' + canonicalJson(value[k], depth + 1)).join(',') + '}';
  }
  throw new Error('Expected JSON value');
}

function requestDigest(request) {
  return crypto.createHash('sha256').update(canonicalJson(request)).digest('hex');
}

function validLoopbackUrl(value) {
  if (typeof value !== 'string' || value.length > 2048 || /[\u0000-\u0020\u007f]/.test(value)) return false;
  try {
    const url = new URL(value);
    return ['http:', 'https:'].includes(url.protocol) &&
      ['127.0.0.1', '[::1]'].includes(url.hostname) &&
      !url.username && !url.password && !url.search && !url.hash && url.href === value;
  } catch { return false; }
}

function isValidPlanRequest(request) {
  return request && typeof request === 'object' && !Array.isArray(request) &&
    Object.keys(request).sort().join(',') === 'finding_id,target_url,vuln_class' &&
    typeof request.finding_id === 'string' && FINDING_ID.test(request.finding_id) &&
    typeof request.vuln_class === 'string' && /^[a-z0-9_]{1,80}$/.test(request.vuln_class) &&
    validLoopbackUrl(request.target_url);
}

function reject(code) {
  return { allowed: false, code };
}

function verifyAndConsumeReceipt(receipt, expected, config, now = Date.now()) {
  // Config is a trust anchor supplied by the operator/supervisor, not MCP args.
  if (!config?.publicKey || !config?.ledgerDir || !config?.subject || !config?.audience) return reject('APPROVAL_NOT_CONFIGURED');
  if (!receipt || typeof receipt !== 'object' || Array.isArray(receipt)) return reject('APPROVAL_REQUIRED');
  const { claims, signature } = receipt;
  if (Object.keys(receipt).sort().join(',') !== 'claims,signature' ||
      !claims || typeof claims !== 'object' || Array.isArray(claims) ||
      Object.keys(claims).sort().join(',') !== CLAIM_FIELDS.join(',') ||
      typeof signature !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(signature)) return reject('INVALID_APPROVAL');
  if (claims.version !== 1 || typeof claims.nonce !== 'string' || !UUID.test(claims.nonce) || typeof claims.request_digest !== 'string' || !HEX64.test(claims.request_digest) ||
      !Number.isSafeInteger(claims.issued_at) || !Number.isSafeInteger(claims.expires_at) ||
      claims.issued_at > now || claims.expires_at <= now ||
      claims.expires_at <= claims.issued_at || claims.expires_at - claims.issued_at > MAX_TTL_MS) return reject('APPROVAL_EXPIRED_OR_INVALID');

  if (claims.subject !== config.subject || claims.audience !== config.audience ||
      claims.action !== expected.action || claims.request_digest !== requestDigest(expected.request)) return reject('APPROVAL_SCOPE_MISMATCH');

  try {
    const key = crypto.createPublicKey(config.publicKey);
    if (key.asymmetricKeyType !== 'ed25519' ||
        !crypto.verify(null, Buffer.from(canonicalJson(claims)), key, Buffer.from(signature, 'base64url'))) return reject('INVALID_APPROVAL_SIGNATURE');
  } catch {
    return reject('INVALID_APPROVAL_SIGNATURE');
  }

  // Atomic exclusive create is also a durable replay ledger across restarts.
  // A trusted host must provision/mprotect this directory outside the model's
  // workspace. Windows ACLs and cross-process directory ownership are host duties.
  try {
    if (!path.isAbsolute(config.ledgerDir)) return reject('APPROVAL_LEDGER_UNAVAILABLE');
    const dir = path.resolve(config.ledgerDir);
    const st = fs.lstatSync(dir);
    if (!st.isDirectory() || st.isSymbolicLink() || fs.realpathSync(dir) !== dir ||
        (process.platform !== 'win32' && (st.mode & 0o077) !== 0)) return reject('APPROVAL_LEDGER_UNAVAILABLE');
    const file = path.join(dir, claims.nonce + '.json');
    const fd = fs.openSync(file, 'wx', 0o600);
    try {
      fs.writeFileSync(fd, JSON.stringify({
        version: 1, nonce: claims.nonce, consumed_at: now, expires_at: claims.expires_at,
        subject: claims.subject, audience: claims.audience, action: claims.action,
        request_digest: claims.request_digest, decision: 'APPROVED_PLAN_NOT_EXECUTED'
      }) + '\n');
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    if (process.platform !== 'win32') {
      const dirFd = fs.openSync(dir, 'r');
      try { fs.fsyncSync(dirFd); } finally { fs.closeSync(dirFd); }
    }
    return { allowed: true, code: 'APPROVED', nonce: claims.nonce, request_digest: claims.request_digest };
  } catch (err) {
    return reject(err.code === 'EEXIST' ? 'APPROVAL_REPLAYED' : 'APPROVAL_LEDGER_UNAVAILABLE');
  }
}

module.exports = { MAX_TTL_MS, PLAN_AUDIENCE, FINDING_ID, canonicalJson, requestDigest, validLoopbackUrl, isValidPlanRequest, verifyAndConsumeReceipt };
