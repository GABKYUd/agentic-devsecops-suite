#!/usr/bin/env node
// Deterministic release inventory + detached Ed25519 verification.
// Run a separately trusted copy against an immutable, staged release directory.
// This tool never generates or receives a signing private key.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const FORMAT = 'kyo-agentic-skill-release-v1';
const MAX_FILES = 4096;
const MAX_FILE_BYTES = 8 * 1024 * 1024;
const MAX_TOTAL_BYTES = 64 * 1024 * 1024;

export function buildManifest(root) {
  const dir = path.resolve(root);
  const rootStat = fs.lstatSync(dir);
  if (!rootStat.isDirectory() || rootStat.isSymbolicLink() || fs.realpathSync(dir) !== dir)
    throw new Error('UNSAFE_RELEASE_ROOT');
  const files = [];
  let total = 0;
  function walk(base, depth = 0) {
    if (depth > 64) throw new Error('RELEASE_DEPTH_LIMIT');
    for (const entry of fs.readdirSync(base, {withFileTypes: true})) {
      if (base === dir && entry.name === '.git') continue; // Git metadata is never distributed
      const abs = path.join(base, entry.name);
      const relative = path.relative(dir, abs).split(path.sep).join('/');
      if (/[\u0000-\u001f\u007f\\]/.test(relative)) throw new Error('UNSAFE_RELEASE_PATH');
      const st = fs.lstatSync(abs);
      if (st.isSymbolicLink()) throw new Error('UNSAFE_RELEASE_LINK');
      if (st.isDirectory()) { walk(abs, depth + 1); continue; }
      if (!st.isFile() || st.nlink !== 1 || st.size > MAX_FILE_BYTES || files.length >= MAX_FILES)
        throw new Error('UNSAFE_RELEASE_FILE');
      const bytes = fs.readFileSync(abs);
      total += bytes.length;
      if (bytes.length !== st.size || total > MAX_TOTAL_BYTES) throw new Error('RELEASE_SIZE_OR_CHANGE');
      files.push({ path: relative, bytes: bytes.length, sha256: crypto.createHash('sha256').update(bytes).digest('hex') });
    }
  }
  walk(dir);
  files.sort((left, right) => left.path < right.path ? -1 : left.path > right.path ? 1 : 0);
  return JSON.stringify({ format: FORMAT, files }) + '\n';
}

export function verifyRelease(root, manifestText, signature, trustedPublicKey) {
  try {
    if (typeof manifestText !== 'string' || Buffer.byteLength(manifestText) > 2 * 1024 * 1024 ||
        typeof signature !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(signature)) return false;
    const key = crypto.createPublicKey(trustedPublicKey);
    if (key.asymmetricKeyType !== 'ed25519' ||
        !crypto.verify(null, Buffer.from(manifestText), key, Buffer.from(signature, 'base64url'))) return false;
    return buildManifest(root) === manifestText;
  } catch { return false; }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [mode, root, manifest, signature, publicKey, ...rest] = process.argv.slice(2);
  try {
    if (mode === '--emit' && root && !manifest) process.stdout.write(buildManifest(root));
    else if (mode === '--verify' && root && manifest && signature && publicKey && !rest.length) {
      const bounded = (file, max) => {
        if (fs.statSync(file).size > max) throw new Error('INTEGRITY_INPUT_TOO_LARGE');
        return fs.readFileSync(file, 'utf8');
      };
      const approved = verifyRelease(root, bounded(manifest, 2*1024*1024), bounded(signature, 256).trim(), bounded(publicKey, 32*1024));
      console.log(approved ? 'SIGNED_RELEASE_VERIFIED' : 'RELEASE_VERIFICATION_FAILED');
      if (!approved) process.exitCode = 1;
    } else throw new Error('USAGE: --emit ROOT | --verify ROOT MANIFEST SIGNATURE TRUSTED_PUBLIC_KEY');
  } catch (error) { console.error('RELEASE_INTEGRITY_ERROR'); process.exitCode = 1; }
}
