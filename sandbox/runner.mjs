/**
 * Trusted host-only sandbox launcher. No arbitrary executable, URL, mount,
 * image tag, credential, or shell argument can be supplied in the request.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import worker from './worker.cjs';

const imagePattern = /^sha256:[a-f0-9]{64}$/;
const namePattern = /^agentic-analysis-[a-f0-9]{32}$/;
const knownChecks = ['non_root', 'no_capabilities', 'no_new_privileges', 'seccomp_filter', 'loopback_only',
  'read_only_root', 'no_docker_socket', 'memory_bounded', 'swap_disabled', 'process_bounded', 'cpu_bounded'];

export function sandboxArgs(imageId, name) {
  if (typeof imageId !== 'string' || !imagePattern.test(imageId) ||
      typeof name !== 'string' || !namePattern.test(name)) throw new Error('INVALID_SANDBOX_CONFIG');
  return [
    'run', '--rm', '--interactive', '--pull=never', '--name', name,
    '--network=none', '--ipc=none', '--cgroupns=private', '--read-only',
    '--user=65532:65532', '--cap-drop=ALL', '--security-opt=no-new-privileges=true',
    '--pids-limit=32', '--memory=128m', '--memory-swap=128m', '--cpus=0.5',
    '--ulimit=nofile=128:128', '--ulimit=core=0:0', '--stop-timeout=1',
    '--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=8m,mode=1777', '--no-healthcheck',
    '--log-driver=none', '--env=NODE_OPTIONS=', '--env=NODE_PATH=', '--env=HOME=/tmp',
    '--workdir=/opt/agentic-sandbox', '--entrypoint=/usr/local/bin/node',
    imageId, '/opt/agentic-sandbox/worker.cjs'
  ];
}

export function validateWorkerResponse(request, response) {
  if (!worker.validRequest(request) || !response || response.operation !== request.operation) return false;
  if (request.operation === 'hash-text') {
    return Object.keys(response).sort().join(',') === 'bytes,lines,operation,sha256' &&
      response.sha256 === crypto.createHash('sha256').update(request.text).digest('hex') &&
      response.bytes === Buffer.byteLength(request.text) &&
      response.lines === (request.text === '' ? 0 : request.text.split('\n').length);
  }
  return Object.keys(response).sort().join(',') === 'checks,operation,passed' &&
    response.passed === true && response.checks && Object.keys(response.checks).length === knownChecks.length &&
    knownChecks.every(check => Object.hasOwn(response.checks, check) && response.checks[check] === true);
}

export function runSandbox(request, { imageId } = {}) {
  if (!worker.validRequest(request)) throw new Error('INVALID_SANDBOX_REQUEST');
  const serialized = JSON.stringify(request);
  if (Buffer.byteLength(serialized) > worker.MAX_INPUT) throw new Error('INVALID_SANDBOX_REQUEST');
  const name = 'agentic-analysis-' + crypto.randomBytes(16).toString('hex');
  sandboxArgs(imageId, name);
  if (process.platform !== 'linux') throw new Error('SANDBOX_UNAVAILABLE');
  const cli = ['/usr/bin/docker', '/usr/local/bin/docker'].find(p => fs.existsSync(p));
  if (!cli || !fs.existsSync('/var/run/docker.sock')) throw new Error('SANDBOX_UNAVAILABLE');
  // The operator owns the daemon and reviewed local image. Never honor ambient
  // DOCKER_HOST, DOCKER_CONTEXT, DOCKER_CONFIG, agent PATH, or credential vars.
  const config = fs.mkdtempSync(path.join(os.tmpdir(), 'agentic-docker-config-'));
  const launch = (command, input, timeout = 20_000) => spawnSync(cli,
    ['--config', config, '--host', 'unix:///var/run/docker.sock', ...command], {
      shell: false, input, encoding: 'utf8', timeout, killSignal: 'SIGKILL',
      maxBuffer: 64 * 1024, cwd: config, env: { PATH: '/usr/bin:/bin', HOME: config, LANG: 'C' }
    });
  try {
    // Inherited image VOLUME declarations could create writable mounts. Deny.
    const inspected = launch(['image', 'inspect', '--format', '{{.Id}}|{{json .Config.Volumes}}', imageId], undefined, 5000);
    if (inspected.error || inspected.status !== 0 ||
        ![imageId + '|null', imageId + '|{}'].includes(inspected.stdout.trim())) throw new Error('UNREVIEWED_OR_UNAVAILABLE_IMAGE');

    // Before every analysis, check the actual runtime isolation controls in a
    // separate disposable container with the exact same launch configuration.
    const invoke = (req, containerName) => {
      const res = launch(sandboxArgs(imageId, containerName), JSON.stringify(req));
      if (res.error || res.status !== 0) {
        // A timed-out client does not prove the container stopped.
        const cleanup = launch(['rm', '--force', containerName], undefined, 5000);
        if (cleanup.error || cleanup.status !== 0 && !/No such container/i.test(cleanup.stderr || ''))
          throw new Error('SANDBOX_CLEANUP_UNCONFIRMED');
        throw new Error('SANDBOX_EXECUTION_FAILED');
      }
      let response;
      try { response = JSON.parse(res.stdout); } catch { throw new Error('INVALID_SANDBOX_RESPONSE'); }
      if (!validateWorkerResponse(req, response)) throw new Error('SANDBOX_CONTROL_OR_RESPONSE_FAILED');
      return response;
    };
    const verification = invoke({ operation: 'verify-isolation' }, name);
    if (request.operation === 'verify-isolation') return verification;
    return invoke(request, 'agentic-analysis-' + crypto.randomBytes(16).toString('hex'));
  } finally {
    fs.rmSync(config, { recursive: true, force: true });
  }
}
