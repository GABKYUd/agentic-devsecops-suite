// Host-side process hygiene for native local tools. Not a sandbox or network policy.
// Install reviewed tool binaries in operator-controlled system paths. Fail
// closed if they are unavailable; never inherit user shell or credential config.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';

const extraKeys = new Set(['COSIGN_PASSWORD', 'PYTHONUTF8', 'SEMGREP_SEND_METRICS']);
export function sanitizedEnvironment(home, extras = {}, platform = process.platform) {
  if (typeof home !== 'string' || !path.isAbsolute(home)) throw new Error('INVALID_TOOL_HOME');
  const fixed = {
    PATH: '/usr/local/bin:/usr/bin:/bin',
    HOME: home, USERPROFILE: home, TMPDIR: home, TMP: home, TEMP: home,
    LANG: 'C', LC_ALL: 'C', NO_COLOR: '1',
    GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: path.join(home, 'gitconfig'),
    GIT_TERMINAL_PROMPT: '0', SEMGREP_SEND_METRICS: 'off',
    PYTHONNOUSERSITE: '1'
  };
  if (platform === 'win32') {
    const systemRoot = process.env.SystemRoot || process.env.SYSTEMROOT;
    if (!systemRoot || !path.isAbsolute(systemRoot)) throw new Error('SYSTEM_ROOT_UNAVAILABLE');
    fixed.SystemRoot = systemRoot;
    fixed.PATH = [path.join(systemRoot, 'System32'), systemRoot].join(path.delimiter);
  }
  for (const [key, value] of Object.entries(extras)) {
    if (!extraKeys.has(key) || typeof value !== 'string') throw new Error('UNAPPROVED_TOOL_ENVIRONMENT');
    fixed[key] = value;
  }
  return fixed;
}

export function spawnSanitized(command, args, options = {}) {
  if (typeof command !== 'string' || !Array.isArray(args)) throw new Error('INVALID_TOOL_COMMAND');
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'devsecops-tool-'));
  try {
    const { env = {}, cwd = home, ...rest } = options;
    return spawnSync(command, args, { ...rest, env: sanitizedEnvironment(home, env), cwd, shell: false });
  } finally { fs.rmSync(home, {recursive: true, force: true}); }
}
