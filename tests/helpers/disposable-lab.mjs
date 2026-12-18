/** Test-only TLS issuer/collector. Never run as a production IdP or SIEM. */
import https from 'node:https';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { parseJsonStrict } from '../../integrations/transport.mjs';
import { spkiFingerprint } from '../../integrations/online-identity.mjs';
import { validateCollectorBatch } from '../../integrations/collector.mjs';
import approval from '../../.agents/mcp/approval.js';

const { canonicalJson } = approval;
const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');
const secret = () => crypto.randomBytes(32).toString('hex');
const same = (a, b) => typeof a === 'string' && Buffer.byteLength(a) === Buffer.byteLength(b) &&
  crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
async function readBody(req) {
  let size = 0;
  const chunks = [];
  for await (const chunk of req) {
    size += chunk.length;
    if (size > 128 * 1024) throw new Error('BODY_LIMIT');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}
export async function startDisposableLab(t) {
  // Generate private key + CA for this process only. No persistent credential,
  // no verification bypass, no external interface or listening port selection.
  const directory = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'agentic-tls-lab-'));
  const cleanupDir = () => fs.rmSync(directory, { recursive: true, force: true });
  t.after(cleanupDir);
  const certPath = path.join(directory, 'cert.pem'), keyPath = path.join(directory, 'tls.pem');
  const generated = spawnSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
    '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1',
    '-keyout', keyPath, '-out', certPath], { encoding: 'utf8', timeout: 15_000, maxBuffer: 128 * 1024, shell: false });
  if (generated.error || generated.status !== 0) throw new Error('DISPOSABLE_TLS_SETUP_FAILED');
  const ca = fs.readFileSync(certPath), tlsKey = fs.readFileSync(keyPath);
  const signer = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const keyPin = { kid: 'fixture-key', alg: 'RS256', sha256: spkiFingerprint(signer.publicKey) };
  const jwk = { ...signer.publicKey.export({ format: 'jwk' }), kid: 'fixture-key', alg: 'RS256', use: 'sig', key_ops: ['verify'] };
  const clientId = 'fixture-client', clientSecret = secret(), collectorSecret = secret();
  const basic = 'Basic ' + Buffer.from(clientId + ':' + clientSecret).toString('base64');
  const audience = 'https://mcp.example.test/review';
  const tokens = new Map();
  const sink = path.join(directory, 'collector');
  fs.mkdirSync(sink, { mode: 0o700 });
  let issuer;
  let metadataMismatch = false, badJwks = false, introspectionUnavailable = false, introspectionMismatch = false, collectorBadAck = false;
  let introspections = 0;
  const server = https.createServer({ key: tlsKey, cert: ca, minVersion: 'TLSv1.2', requestTimeout: 5000, headersTimeout: 5000 }, async (req, res) => {
    const send = (status, json) => {
      if (!res.headersSent) res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(json));
    };
    try {
      if (req.method === 'GET' && req.url === '/.well-known/openid-configuration') {
        return send(200, { issuer: metadataMismatch ? issuer + '/unexpected' : issuer, jwks_uri: issuer + '/jwks',
          token_endpoint: issuer + '/token', introspection_endpoint: issuer + '/introspect', revocation_endpoint: issuer + '/revoke' });
      }
      if (req.method === 'GET' && req.url === '/jwks') return send(200, { keys: [badJwks ? { ...jwk, alg: 'EdDSA' } : jwk] });
      if (req.method !== 'POST') return send(404, { error: 'not_found' });
      if (req.url === '/collect') {
        if (!same(req.headers.authorization, 'Bearer ' + collectorSecret)) return send(401, { error: 'unauthorized' });
        const batch = parseJsonStrict(await readBody(req));
        if (!validateCollectorBatch(batch)) return send(400, { error: 'invalid_batch' });
        const file = path.join(sink, batch.batch_sha256 + '.json');
        const serialized = canonicalJson(batch);
        try {
          const fd = fs.openSync(file, 'wx', 0o600);
          try { fs.writeFileSync(fd, serialized); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
          const d = fs.openSync(sink, 'r'); try { fs.fsyncSync(d); } finally { fs.closeSync(d); }
        } catch (e) {
          if (e.code !== 'EEXIST' || fs.readFileSync(file, 'utf8') !== serialized) throw e;
        }
        return send(202, { accepted: true, batch_sha256: collectorBadAck ? '0'.repeat(64) : batch.batch_sha256,
          last_sequence: batch.last_sequence, event_count: batch.events.length });
      }
      if (!same(req.headers.authorization, basic)) return send(401, { error: 'unauthorized' });
      const form = new URLSearchParams((await readBody(req)).toString('utf8'));
      if (req.url === '/token') {
        if (form.get('grant_type') !== 'client_credentials' || !['review:read', 'review:write'].includes(form.get('scope')) || tokens.size >= 32)
          return send(400, { error: 'invalid_grant' });
        const iat = Math.floor(Date.now() / 1000);
        const claims = { iss: issuer, aud: audience, sub: 'fixture-principal', client_id: clientId, sid: 'fixture-session',
          jti: crypto.randomUUID(), iat, exp: iat + 120, scope: form.get('scope') };
        const data = encode({ alg: 'RS256', typ: 'at+jwt', kid: 'fixture-key' }) + '.' + encode(claims);
        const token = data + '.' + crypto.sign('RSA-SHA256', Buffer.from(data), signer.privateKey).toString('base64url');
        tokens.set(token, { claims, active: true });
        return send(200, { access_token: token, token_type: 'Bearer', expires_in: 120 });
      }
      if (req.url === '/introspect') {
        introspections++;
        if (introspectionUnavailable) return send(503, { error: 'unavailable' });
        const token = tokens.get(form.get('token'));
        if (!token?.active || token.claims.exp <= Date.now() / 1000) return send(200, { active: false });
        return send(200, { active: true, ...token.claims, ...(introspectionMismatch ? { scope: 'other:scope' } : {}) });
      }
      if (req.url === '/revoke') {
        const token = tokens.get(form.get('token')); if (token) token.active = false;
        return send(200, {});
      }
      return send(404, { error: 'not_found' });
    } catch { return send(400, { error: 'invalid_request' }); }
  });
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
  issuer = 'https://127.0.0.1:' + server.address().port;
  t.after(() => { server.closeAllConnections(); return new Promise(resolve => server.close(resolve)); });
  return {
    directory, sink, ca, issuer, audience, clientId, clientSecret, collectorSecret, keyPin, basic,
    identityConfig: { issuer, audience, discoveryUrl: issuer + '/.well-known/openid-configuration', jwksUrl: issuer + '/jwks',
      introspectionUrl: issuer + '/introspect', keyPins: [keyPin], allowedClientIds: [clientId],
      allowedScopes: ['review:read', 'review:write'], introspectionClientId: clientId, introspectionSecret: clientSecret, ca },
    set metadataMismatch(value) { metadataMismatch = value; }, set badJwks(value) { badJwks = value; },
    set introspectionUnavailable(value) { introspectionUnavailable = value; }, set introspectionMismatch(value) { introspectionMismatch = value; },
    set collectorBadAck(value) { collectorBadAck = value; }, get introspections() { return introspections; }
  };
}
