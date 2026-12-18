'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const worker = require('../sandbox/worker.cjs');
const library = import('../sandbox/runner.mjs');
const image = 'sha256:' + 'a'.repeat(64);
const container = 'agentic-analysis-' + 'b'.repeat(32);

test('fixed Docker contract denies network, host mounts, privileges and unbounded resources', async () => {
  const { sandboxArgs } = await library;
  const args = sandboxArgs(image, container);
  for (const flag of ['--network=none', '--ipc=none', '--cgroupns=private', '--read-only', '--user=65532:65532',
    '--cap-drop=ALL', '--security-opt=no-new-privileges=true', '--pids-limit=32', '--memory=128m',
    '--memory-swap=128m', '--cpus=0.5', '--pull=never', '--no-healthcheck', '--log-driver=none']) assert.ok(args.includes(flag), flag);
  assert.ok(!args.some(x => /^(?:--privileged|--mount|--volume|-v$|--device|--publish|--pid=host|--network=host)/.test(x)));
  assert.deepEqual(args.slice(-2), [image, '/opt/agentic-sandbox/worker.cjs']);
  for (const bad of ['node:latest', '--privileged', 'docker.io/image', 'sha256:wrong']) {
    assert.throws(() => sandboxArgs(bad, container), /INVALID_SANDBOX_CONFIG/);
  }
  assert.throws(() => sandboxArgs(image, 'other-container'), /INVALID_SANDBOX_CONFIG/);
});

test('worker handles bounded data without interpreting it as a command', async () => {
  const { validateWorkerResponse } = await library;
  const request = { operation: 'hash-text', text: 'synthetic\ntext; not a command' };
  const result = worker.analyze(request);
  assert.equal(result.bytes, Buffer.byteLength(request.text));
  assert.equal(result.lines, 2);
  assert.equal(validateWorkerResponse(request, result), true);
  assert.equal(validateWorkerResponse(request, { ...result, bytes: 1 }), false);
  assert.equal(validateWorkerResponse(request, { ...result, output: 'extra' }), false);
  for (const bad of [{ operation: 'exec', command: 'fixture' }, { operation: 'hash-text', text: 'a', args: ['x'] },
    { operation: 'hash-text', text: 'a'.repeat(32769) }, { operation: 'verify-isolation', extra: true }]) {
    assert.equal(worker.validRequest(bad), false);
    assert.throws(() => worker.analyze(bad), /INVALID_WORKER_REQUEST/);
  }
});

test('missing native worker checks cannot masquerade as successful isolation', async () => {
  const { validateWorkerResponse } = await library;
  const result = worker.analyze({ operation: 'verify-isolation' });
  assert.equal(Object.keys(result.checks).length, 11);
  assert.equal(validateWorkerResponse({ operation: 'verify-isolation' }, { ...result, checks: { non_root: true }, passed: true }), false);
  const checks = Object.fromEntries(Object.keys(result.checks).map(k => [k, true]));
  assert.ok(validateWorkerResponse({ operation: 'verify-isolation' }, { operation: 'verify-isolation', checks, passed: true }));
  checks.seccomp_filter = false;
  assert.equal(validateWorkerResponse({ operation: 'verify-isolation' }, { operation: 'verify-isolation', checks, passed: true }), false);
});

test('sandbox errors do not fall back to a normal process; invalid requests rejected before launch', async () => {
  const { runSandbox } = await library;
  assert.throws(() => runSandbox({ operation: 'exec' }, { imageId: image }), /INVALID_SANDBOX_REQUEST/);
  assert.throws(() => runSandbox({ operation: 'hash-text', text: 'fixture' }, { imageId: 'node:latest' }), /INVALID_SANDBOX_CONFIG/);
  // Never contact an available daemon automatically. On this host only verify
  // missing-runtime behavior when it is known unavailable.
  if (process.platform !== 'linux' || !fs.existsSync('/var/run/docker.sock') ||
      !['/usr/bin/docker', '/usr/local/bin/docker'].some(p => fs.existsSync(p))) {
    assert.throws(() => runSandbox({ operation: 'hash-text', text: 'fixture' }, { imageId: image }), /SANDBOX_UNAVAILABLE/);
  }
});

test('worker CLI refuses to analyze outside the required native isolation boundary', () => {
  const probe = worker.analyze({ operation: 'verify-isolation' });
  if (probe.passed) return; // A genuinely isolated test process may satisfy it.
  const res = spawnSync(process.execPath, [path.resolve(__dirname, '../sandbox/worker.cjs')], {
    input: JSON.stringify({ operation: 'hash-text', text: 'fixture' }), encoding: 'utf8', timeout: 3000
  });
  assert.equal(res.status, 2);
  assert.equal(res.stdout, '');
});

test('generated container recipe requires an explicit official Node digest and one-shot worker', async () => {
  const { renderSandboxDockerfile } = await import('../tools/render-sandbox-dockerfile.mjs');
  const pinned = 'docker.io/library/node@sha256:' + 'a'.repeat(64);
  const recipe = renderSandboxDockerfile(pinned);
  assert.ok(recipe.startsWith('FROM ' + pinned + '\n'));
  assert.ok(recipe.includes('USER 65532:65532'));
  assert.ok(recipe.includes('HEALTHCHECK NONE'));
  assert.ok(!/\bRUN\b|\bARG\b/.test(recipe));
  for (const base of ['node:22', 'docker.io/library/node:22-bookworm-slim', 'docker.io/library/node@sha256:short',
    'other.registry/node@sha256:' + 'a'.repeat(64), pinned + '\nRUN unexpected']) {
    assert.throws(() => renderSandboxDockerfile(base), /REVIEWED_BASE_DIGEST_REQUIRED/);
  }
});
