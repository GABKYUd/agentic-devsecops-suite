#!/usr/bin/env node
// Offline-only integration report. Do not infer live assurance from test output.
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
const repo = fileURLToPath(new URL('../', import.meta.url));
const suites = [
  'tests/jwt-identity-adapter.test.cjs', 'tests/sandbox.test.cjs',
  'tests/audit-ledger.test.cjs', 'tests/integration-verification.test.cjs'
];
const results = [];
for (const suite of suites) {
  const result = spawnSync(process.execPath, ['--test', '--test-reporter=tap', path.join(repo, suite)], {
    cwd: repo, encoding: 'utf8', timeout: 30_000, maxBuffer: 1024 * 1024,
    shell: false, env: { ...process.env, NODE_OPTIONS: '' }
  });
  const count = key => {
    const m = (result.stdout || '').match(new RegExp('^# ' + key + ' (\\d+)$', 'm'));
    return m ? Number(m[1]) : null;
  };
  const pass = count('pass'), fail = count('fail'), skipped = count('skipped'), tests = count('tests');
  const status = !result.error && result.status === 0 && tests > 0 && pass === tests && fail === 0 && skipped === 0 ? 'PASSED' :
    !result.error && result.status === 0 && skipped > 0 ? 'PARTIAL' : 'FAILED';
  results.push({ suite, status, tests, passed: pass, failed: fail, skipped });
  if (status !== 'PASSED') process.stderr.write((result.stdout || '') + (result.stderr || ''));
}
const passed = results.every(x => x.status === 'PASSED');
console.log(JSON.stringify({
  evidence_type: 'deterministic_and_local_integration', status: passed ? 'PASSED' : 'NOT_VERIFIED',
  results, native_container_isolation: 'NOT_RUN_USE_VERIFY_SANDBOX',
  external_identity_provider: 'NOT_VERIFIED', live_llm: 'NOT_VERIFIED', external_siem: 'NOT_VERIFIED',
  production_execution: 'NOT_VERIFIED'
}, null, 2));
if (!passed) process.exitCode = 1;
