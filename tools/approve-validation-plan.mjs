#!/usr/bin/env node
// Operator-only interactive signer. Run on a separately trusted host as an
// authorized reviewer. Never expose the private key or this tool to an agent
// with access to the signing key. This approves a read-only plan, not execution.
import fs from 'node:fs';
import crypto from 'node:crypto';
import readline from 'node:readline/promises';
import approval from '../.agents/mcp/approval.js';

const [requestPath, privateKeyPath, subject, ...extra] = process.argv.slice(2);
if (!requestPath || !privateKeyPath || !subject || extra.length || !process.stdin.isTTY || !process.stderr.isTTY) {
  console.error('Usage (interactive operator terminal): node tools/approve-validation-plan.mjs <request.json> <private-key.pem> <trusted-subject>');
  process.exit(1);
}
if (!/^[A-Za-z0-9._:@-]{1,128}$/.test(subject)) {
  console.error('Invalid trusted subject.');
  process.exit(1);
}
let request, key;
try {
  if (fs.statSync(requestPath).size > 4096) throw new Error('Request too large');
  request = JSON.parse(fs.readFileSync(requestPath, 'utf8'));
  if (!approval.isValidPlanRequest(request)) throw new Error('Invalid plan request');
  key = crypto.createPrivateKey(fs.readFileSync(privateKeyPath));
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('Expected an Ed25519 private key');
} catch {
  console.error('The request or signing key could not be validated.');
  process.exit(1);
}
console.error('Review this exact local lab validation plan (no execution authority):');
console.error(JSON.stringify({ subject, ...request }, null, 2));
console.error('Ensure you own or have authorization for the isolated test environment.');
const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
let response;
try { response = await rl.question('Type APPROVE to sign this single-use plan receipt: '); }
finally { rl.close(); }
if (response !== 'APPROVE') {
  console.error('Not approved.');
  process.exit(1);
}
const now = Date.now();
const claims = {
  version: 1, action: 'validation-plan', audience: approval.PLAN_AUDIENCE, subject,
  request_digest: approval.requestDigest(request), issued_at: now,
  expires_at: now + approval.MAX_TTL_MS, nonce: crypto.randomUUID()
};
const signature = crypto.sign(null, Buffer.from(approval.canonicalJson(claims)), key).toString('base64url');
process.stdout.write(JSON.stringify({ claims, signature }) + '\n');
