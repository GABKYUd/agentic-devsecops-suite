#!/usr/bin/env node
import { pathToFileURL } from 'node:url';

// The operator must obtain and review the official Node base digest independently.
// No default tag, build-arg substitution, network request, or image pull.
export function renderSandboxDockerfile(baseImage) {
  if (typeof baseImage !== 'string' || !/^docker\.io\/library\/node@sha256:[a-f0-9]{64}$/.test(baseImage)) {
    throw new Error('REVIEWED_BASE_DIGEST_REQUIRED');
  }
  return [
    'FROM ' + baseImage,
    'WORKDIR /opt/agentic-sandbox',
    'COPY --chown=0:0 worker.cjs /opt/agentic-sandbox/worker.cjs',
    'USER 65532:65532',
    'HEALTHCHECK NONE', // One-shot worker, never a long-running service.
    'ENTRYPOINT ["/usr/local/bin/node", "/opt/agentic-sandbox/worker.cjs"]',
    ''
  ].join('\n');
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  if (process.argv.length !== 4 || process.argv[2] !== '--base') {
    console.error('Usage: node tools/render-sandbox-dockerfile.mjs --base docker.io/library/node@sha256:<reviewed digest>');
    process.exitCode = 2;
  } else {
    try { process.stdout.write(renderSandboxDockerfile(process.argv[3])); }
    catch (error) { console.error(error.message); process.exitCode = 2; }
  }
}
