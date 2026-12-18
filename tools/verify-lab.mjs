// Separate explicit evidence gate: disposable local TLS/HTTP only, no external services.
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
const repo = fileURLToPath(new URL('../', import.meta.url));
const run = spawnSync(process.execPath, ['--test', '--test-reporter=tap', 'tests/live-lab.test.cjs', 'tests/model-evaluation.test.cjs'], {
  cwd: repo, encoding: 'utf8', timeout: 60_000, maxBuffer: 1024 * 1024,
  shell: false, env: { ...process.env, NODE_OPTIONS: '' }
});
const count = key => Number((run.stdout || '').match(new RegExp('^# ' + key + ' (\\d+)$', 'm'))?.[1] ?? -1);
const tests = count('tests'), passed = count('pass'), skipped = count('skipped'), failed = count('fail');
const ok = !run.error && run.status === 0 && tests >= 8 && passed === tests && skipped === 0 && failed === 0;
if (!ok) process.stderr.write((run.stdout || '') + (run.stderr || ''));
console.log(JSON.stringify({ evidence_type: 'disposable_local_transport_lab', status: ok ? 'PASSED' : 'NOT_VERIFIED',
  tests, passed, skipped, failed, local_tls_identity: ok ? 'VERIFIED_IN_LAB' : 'NOT_VERIFIED',
  local_collector_receipt: ok ? 'VERIFIED_IN_LAB' : 'NOT_VERIFIED',
  local_mock_model_transport: ok ? 'VERIFIED_IN_LAB' : 'NOT_VERIFIED',
  external_identity_provider: 'NOT_VERIFIED', external_siem: 'NOT_VERIFIED', live_model_inference: 'NOT_RUN',
  production_execution: 'NOT_VERIFIED' }, null, 2));
if (!ok) process.exitCode = 1;
