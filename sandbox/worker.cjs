'use strict';
// Fixed, reviewed data-only worker. This is NOT a general command interpreter.
const fs = require('node:fs');
const os = require('node:os');
const crypto = require('node:crypto');
const MAX_INPUT = 48 * 1024;
const MAX_TEXT = 32 * 1024;

function validRequest(x) {
  if (!x || typeof x !== 'object' || Array.isArray(x)) return false;
  const keys = Object.keys(x).sort().join(',');
  return (keys === 'operation' && x.operation === 'verify-isolation') ||
    (keys === 'operation,text' && x.operation === 'hash-text' &&
      typeof x.text === 'string' && Buffer.byteLength(x.text) <= MAX_TEXT);
}
function read(path) {
  try { return fs.readFileSync(path, 'utf8').trim(); } catch { return ''; }
}
function probe() {
  const status = read('/proc/self/status');
  const mount = read('/proc/self/mountinfo').split('\n').map(line => line.split(' ')).find(fields => fields[4] === '/');
  const field = name => status.match(new RegExp('^' + name + ':\\s*(\\S+)', 'm'))?.[1];
  const memory = read('/sys/fs/cgroup/memory.max');
  const swap = read('/sys/fs/cgroup/memory.swap.max');
  const pids = read('/sys/fs/cgroup/pids.max');
  const cpu = read('/sys/fs/cgroup/cpu.max').split(/\s+/).map(Number);
  const noSocket = !fs.existsSync('/var/run/docker.sock') && !fs.existsSync('/run/docker.sock');
  let loopbackOnly = false;
  try { loopbackOnly = Object.keys(os.networkInterfaces()).join(',') === 'lo'; } catch { /* no evidence: deny */ }
  return {
    non_root: process.getuid?.() === 65532 && process.getgid?.() === 65532,
    no_capabilities: /^0+$/.test(field('CapEff') || '') && /^0+$/.test(field('CapBnd') || ''),
    no_new_privileges: field('NoNewPrivs') === '1',
    seccomp_filter: field('Seccomp') === '2',
    loopback_only: loopbackOnly,
    read_only_root: Boolean(mount?.[5]?.split(',').includes('ro')),
    no_docker_socket: noSocket,
    memory_bounded: /^\d+$/.test(memory) && Number(memory) > 0 && Number(memory) <= 128 * 1024 * 1024,
    swap_disabled: swap === '0',
    process_bounded: /^\d+$/.test(pids) && Number(pids) > 0 && Number(pids) <= 32,
    cpu_bounded: cpu.length === 2 && cpu.every(n => Number.isFinite(n) && n > 0) && cpu[0] / cpu[1] <= 0.5
  };
}

function analyze(request) {
  if (!validRequest(request)) throw new Error('INVALID_WORKER_REQUEST');
  if (request.operation === 'verify-isolation') {
    const checks = probe();
    return { operation: request.operation, checks, passed: Object.values(checks).every(Boolean) };
  }
  return { operation: request.operation, sha256: crypto.createHash('sha256').update(request.text).digest('hex'),
    bytes: Buffer.byteLength(request.text), lines: request.text === '' ? 0 : request.text.split('\n').length };
}

if (require.main === module) {
  const chunks = [];
  let length = 0;
  process.stdin.on('data', chunk => {
    length += chunk.length;
    if (length > MAX_INPUT) {
      process.stderr.write('INPUT_LIMIT\n');
      process.exit(2);
    }
    chunks.push(chunk);
  });
  process.stdin.on('end', () => {
    try {
      const request = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)));
      if (request?.operation === 'hash-text' && !Object.values(probe()).every(Boolean)) throw new Error('ISOLATION_REQUIRED');
      process.stdout.write(JSON.stringify(analyze(request)) + '\n');
    } catch {
      process.stderr.write('INVALID_WORKER_REQUEST\n');
      process.exitCode = 2;
    }
  });
}
module.exports = { validRequest, analyze, MAX_INPUT };
