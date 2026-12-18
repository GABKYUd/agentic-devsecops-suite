'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { canonicalJson, requestDigest, PLAN_AUDIENCE } = require('../.agents/mcp/approval.js');

const server = path.resolve(__dirname, '../.agents/mcp/server.js');
const signer = path.resolve(__dirname, '../tools/approve-validation-plan.mjs');
const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
const otherKey = crypto.generateKeyPairSync('ed25519').privateKey;
const publicPem = publicKey.export({ type: 'spki', format: 'pem' });
const subject = 'fixture-operator';
const request = { finding_id: 'TEST-01', vuln_class: 'idor', target_url: 'http://127.0.0.1:8080/lab' };
const complete = {
  finding_id: 'TEST-01', vuln_class: 'idor', target_endpoint: '/lab',
  source_to_sink_evidence: 'Synthetic fixture source and sink trace under review',
  access_prerequisites: 'standard_user', business_impact: 'Synthetic test data confidentiality impact',
  is_unique: true, is_in_scope: true,
  empirical_repro_steps: 'Operator-provided differential test result pending review', severity: 'Medium'
};

function issue(req = request, overrides = {}, signingKey = privateKey) {
  const now = Date.now();
  const claims = {
    version: 1, action: 'validation-plan', subject, audience: PLAN_AUDIENCE,
    request_digest: requestDigest(req), issued_at: now - 100,
    expires_at: now + 60_000, nonce: crypto.randomUUID(), ...overrides
  };
  return { claims, signature: crypto.sign(null, Buffer.from(canonicalJson(claims)), signingKey).toString('base64url') };
}
function envWithLedger(t) {
  const dir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'devsecops-approval-test-'));
  fs.chmodSync(dir, 0o700);
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return {
    DEVSECOPS_APPROVAL_PUBLIC_KEY: publicPem,
    DEVSECOPS_APPROVAL_SUBJECT: subject,
    DEVSECOPS_APPROVAL_LEDGER_DIR: dir
  };
}
function rpc(name, args, config = {}) {
  const env = { ...process.env };
  for (const key of Object.keys(env)) if (key.startsWith('DEVSECOPS_APPROVAL_')) delete env[key];
  Object.assign(env, config);
  const run = spawnSync(process.execPath, [server], {
    input: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }) + '\n',
    encoding: 'utf8', env, timeout: 10_000
  });
  assert.equal(run.status, 0, run.stderr);
  const response = JSON.parse(run.stdout.trim());
  return { value: JSON.parse(response.result.content[0].text), isError: response.result.isError };
}
const plan = (receipt, config, req = request) => rpc('get_wsl_validation_probe', { ...req, approval_receipt: receipt }, config);
const code = (receipt, config, req) => plan(receipt, config, req).value.code;

test('complete and incomplete self-reported evidence cannot authorize or create a blocking manifest', () => {
  const r = rpc('evaluate_7_question_gate', complete).value;
  assert.equal(r.status, 'READY_FOR_HUMAN_REVIEW');
  assert.equal(r.evidence_verified, false);
  assert.equal(r.authorization_granted, false);
  assert.equal(r.approval_token, null);
  assert.equal(r.pipeline_manifest_contract, null);
  for (const candidate of [
    { ...complete, severity: undefined }, { ...complete, is_unique: 'true' },
    { ...complete, is_in_scope: 1 }, { ...complete, access_prerequisites: 'unknown' },
    { ...complete, source_to_sink_evidence: [] }, { ...complete, empirical_repro_steps: 'short' }
  ]) assert.equal(rpc('evaluate_7_question_gate', candidate).value.status, 'HYPOTHESIS');
  assert.equal(rpc('evaluate_7_question_gate', { ...complete, vuln_class: 'unknown' }).value.code, 'INVALID_ARGUMENTS');
});

test('no trust configuration, missing receipt, old gate token and arbitrary options fail closed', t => {
  const config = envWithLedger(t);
  assert.equal(code(issue(), {}), 'APPROVAL_NOT_CONFIGURED');
  assert.equal(code(undefined, config), 'APPROVAL_REQUIRED');
  const old = rpc('get_wsl_validation_probe', { ...request, approval_token: 'gate_legacy' }, config);
  assert.equal(old.isError, true);
  assert.equal(old.value.code, 'INVALID_ARGUMENTS');
  assert.equal(rpc('get_wsl_validation_probe', { ...request, auth_header: 'fixture', approval_receipt: issue() }, config).value.code, 'INVALID_ARGUMENTS');
  assert.equal(rpc('get_wsl_validation_probe', { ...request, method: 'GET', approval_receipt: issue() }, config).value.code, 'INVALID_ARGUMENTS');
});

test('approval is bound to exact finding, class, target, identity, audience, action and signer', t => {
  const config = envWithLedger(t);
  for (const req of [
    { ...request, finding_id: 'TEST-02' }, { ...request, vuln_class: 'sqli' },
    { ...request, target_url: 'http://127.0.0.1:8081/lab' }
  ]) assert.equal(code(issue(), config, req), 'APPROVAL_SCOPE_MISMATCH');
  for (const overrides of [{ subject: 'other' }, { audience: 'other' }, { action: 'other' }])
    assert.equal(code(issue(request, overrides), config), 'APPROVAL_SCOPE_MISMATCH');
  assert.equal(code(issue(request, {}, otherKey), config), 'INVALID_APPROVAL_SIGNATURE');
  const tampered = issue();
  tampered.signature = 'A'.repeat(86);
  assert.equal(code(tampered, config), 'INVALID_APPROVAL_SIGNATURE');
});

test('expiry, future issue time and excessive TTL are refused', t => {
  const config = envWithLedger(t);
  const now = Date.now();
  for (const overrides of [
    { issued_at: now - 120_000, expires_at: now - 10_000 },
    { issued_at: now + 10_000, expires_at: now + 20_000 },
    { issued_at: now - 100, expires_at: now + 600_000 }
  ]) assert.equal(code(issue(request, overrides), config), 'APPROVAL_EXPIRED_OR_INVALID');
});

test('only canonical literal loopback target metadata is accepted', t => {
  const config = envWithLedger(t);
  for (const target_url of [
    'https://example.com/lab', 'http://10.0.0.1/lab', 'http://169.254.169.254/lab',
    'http://localhost:8080/lab', 'ftp://127.0.0.1/lab', 'http://user@127.0.0.1/lab',
    'http://127.0.0.1/lab?secret=fixture', 'http://127.0.0.1/lab#fragment',
    'http://127.1/lab', 'http://127.0.0.1/lab\n'
  ]) {
    const req = { ...request, target_url };
    assert.equal(code(issue(req), config, req), 'TARGET_HOST_NOT_ALLOWED');
  }
  const ipv6 = { ...request, target_url: 'http://[::1]:8080/lab' };
  assert.equal(plan(issue(ipv6), config, ipv6).value.status, 'PLAN_APPROVED_NOT_EXECUTED');
});

test('valid receipt produces only plan metadata; durable nonce consumption survives fresh process', t => {
  const config = envWithLedger(t);
  const receipt = issue();
  const result = plan(receipt, config).value;
  assert.equal(result.status, 'PLAN_APPROVED_NOT_EXECUTED');
  assert.equal(result.execution_authorized, false);
  assert.equal(result.executed, false);
  assert.equal(result.validation_plan.target_url, request.target_url);
  for (const key of ['raw_command', 'wsl_command', 'docker_command', 'vm_ssh_command', 'approval_receipt', 'approval_token']) assert.equal(Object.hasOwn(result, key), false);
  const record = JSON.parse(fs.readFileSync(path.join(config.DEVSECOPS_APPROVAL_LEDGER_DIR, receipt.claims.nonce + '.json'), 'utf8'));
  assert.equal(record.request_digest, requestDigest(request));
  assert.equal(record.decision, 'APPROVED_PLAN_NOT_EXECUTED');
  assert.equal(Object.hasOwn(record, 'signature'), false);
  assert.equal(code(receipt, config), 'APPROVAL_REPLAYED');
});

test('invalid ledger fails closed rather than issuing a plan', t => {
  const config = envWithLedger(t);
  assert.equal(code(issue(), { ...config, DEVSECOPS_APPROVAL_LEDGER_DIR: path.join(config.DEVSECOPS_APPROVAL_LEDGER_DIR, 'absent') }), 'APPROVAL_LEDGER_UNAVAILABLE');
  if (process.platform !== 'win32') {
    fs.chmodSync(config.DEVSECOPS_APPROVAL_LEDGER_DIR, 0o755);
    assert.equal(code(issue(), config), 'APPROVAL_LEDGER_UNAVAILABLE');
  }
});

test('skill proposal accepts only known safe IDs and grants no execution authority', () => {
  const base = { target_scope: 'test', reasoning: 'review', planned_actions: 'static review' };
  const ok = rpc('explain_and_request_skill_approval', { ...base, skill_name: 'container-k8s-hardening' }).value;
  assert.equal(ok.gate_status, 'PENDING_DEVELOPER_APPROVAL');
  assert.equal(ok.execution_authorized, false);
  assert.equal(rpc('explain_and_request_skill_approval', { ...base, skill_name: '../mcp' }).value.code, 'INVALID_ARGUMENTS');
  assert.equal(rpc('explain_and_request_skill_approval', { ...base, skill_name: 'not-installed' }).value.code, 'INVALID_SKILL');
});

test('operator signing tool refuses unattended input', () => {
  const result = spawnSync(process.execPath, [signer, 'request.json', 'key.pem', subject], {
    input: 'APPROVE\n', encoding: 'utf8', timeout: 5000
  });
  assert.equal(result.status, 1);
  assert.equal(result.stdout, '');
});
