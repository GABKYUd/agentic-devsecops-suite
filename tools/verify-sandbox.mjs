#!/usr/bin/env node
import { runSandbox } from '../sandbox/runner.mjs';
const args = process.argv.slice(2);
if (args.length !== 2 || args[0] !== '--image-id') {
  console.error('Usage: npm run verify:sandbox -- --image-id sha256:<reviewed local image ID>');
  process.exitCode = 2;
} else {
  try {
    const result = runSandbox({ operation: 'verify-isolation' }, { imageId: args[1] });
    const analysis = runSandbox({ operation: 'hash-text', text: 'synthetic isolation fixture' }, { imageId: args[1] });
    console.log(JSON.stringify({ evidence_type: 'native_local_container', checks: result.checks, analysis_passed: analysis.operation === 'hash-text', external_verified: false }, null, 2));
  } catch (error) {
    console.error(JSON.stringify({ evidence_type: 'native_local_container', status: 'NOT_VERIFIED', reason: error.message }));
    process.exitCode = 1;
  }
}
