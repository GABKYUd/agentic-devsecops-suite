const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const root = path.resolve(__dirname, '..');
const fixture = 'KYO_SYNTHETIC_CONFIDENTIAL_TEXT';
const inFixture = (fn) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kyo-confidentiality-'));
  try { return fn(dir); } finally { fs.rmSync(dir, { recursive: true, force: true }); }
};
test('local diagnostic JSON withholds matched source', async () => {
  const { runSastSuite } = await import('../.agents/skills/appsec-sast-semgrep-orchestrator/scripts/run-sast-suite.mjs');
  const { auditAiSecops } = await import('../.agents/skills/ai-llm-secops-guardrails/scripts/audit-ai-secops.mjs');
  const { auditSupplyChain } = await import('../.agents/skills/supply-chain-sbom-governance/scripts/audit-supply-chain.mjs');
  const { auditDirectory } = await import('../.agents/skills/container-k8s-hardening/scripts/audit-l1-l7.mjs');
  inFixture(dir => {
    fs.writeFileSync(path.join(dir, 'app.js'), 'const systemPrompt = `You are helper for ${req.body.user}`; // ' + fixture);
    fs.writeFileSync(path.join(dir, 'dsp.cpp'), 'void f(char* d, const char* s) { strcpy(d, s); } // ' + fixture);
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({name:'fixture', scripts:{prepare:'eval('+fixture+')'}}));
    fs.writeFileSync(path.join(dir, 'Dockerfile'), 'FROM node:22\nUSER root\nRUN echo '+fixture+'\n');
    const ai = auditAiSecops(dir);
    const sast = runSastSuite(dir);
    const supply = auditSupplyChain(dir);
    const container = auditDirectory(dir);
    assert.ok(ai.active_findings_count > 0, 'AI fixture must trigger');
    assert.ok(sast.active_findings_count > 0, 'SAST fixture must trigger');
    assert.ok(supply.findings_count > 0, 'supply-chain fixture must trigger');
    assert.ok(container.findings_count > 0, 'container fixture must trigger');
    for (const report of [ai, sast, supply, container]) assert.ok(!JSON.stringify(report).includes(fixture), 'confidential fixture leaked');
    assert.ok(sast.active_findings.every(f => f.snippet === '[SOURCE WITHHELD]'));
  });
});
test('MCP response is withheld without trusted host disclosure approval', async () => {
  const { McpPolicyProxy } = await import('../.agents/skills/ai-llm-redteam-and-mcp-proxy/assets/mcp-policy-proxy.mjs');
  assert.equal(McpPolicyProxy.prototype.sanitizeToolResponse(fixture), '[OUTPUT WITHHELD: DISCLOSURE NOT APPROVED]');
  assert.equal(McpPolicyProxy.prototype.sanitizeToolResponse(fixture, {disclosureApproved:'true'}), '[OUTPUT WITHHELD: DISCLOSURE NOT APPROVED]');
});
test('POSIX wrapper does not consult cluster CLI by default', {skip: process.platform === 'win32'}, () => {
  inFixture(dir => {
    const bin = path.join(dir, 'kubectl');
    const marker = path.join(dir, 'called');
    fs.writeFileSync(bin, '#!/bin/sh\n: > "$KYO_TEST_MARKER"\nexit 1\n', {mode:0o700});
    const wrapper = path.join(root, '.agents/skills/container-k8s-hardening/scripts/audit-readonly.sh');
    const env = {...process.env, PATH: dir + path.delimiter + process.env.PATH, KYO_TEST_MARKER:marker, DEVSECOPS_LIVE_CLUSTER_APPROVED:'', DEVSECOPS_APPROVED_KUBE_CONTEXT:''};
    const result = spawnSync('bash', [wrapper, dir], {env, encoding:'utf8'});
    assert.equal(result.status, 0, result.stderr);
    assert.equal(fs.existsSync(marker), false);
  });
});
