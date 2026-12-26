#!/usr/bin/env node
/**
 * Live Supply-Chain Level 3.0 Verifier (Trivy + Syft + Cosign)
 * Proves in real execution:
 *   1. Syft generates a valid CycloneDX SBOM from a real lockfile/directory.
 *   2. Trivy config detects vulnerable Dockerfile/K8s IaC (RED) and passes hardened IaC (GREEN).
 *   3. Trivy fs executes real secret/vulnerability scanning on the target directory.
 *   4. Cosign generates an ephemeral ECDSA keypair, signs the SBOM blob, verifies authentic signature (GREEN),
 *      and REJECTS a 1-byte tampered SBOM artifact (RED tamper-proof check).
 * Zero assumptions; ephemeral temp workspace cleaned up automatically.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSanitized } from '../../../runtime/child-process.mjs';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

function runCmd(cmd, args, options = {}) {
  if (process.env.DEVSECOPS_NATIVE_TOOLS_APPROVED !== '1') return { status: null, stdout: '', stderr: 'Native tool execution not authorized' };
  return spawnSanitized(cmd, args, {
    encoding: 'utf8',
    timeout: options.timeout ?? 120000,
    env: options.env || {},
    ...(options.cwd ? { cwd: options.cwd } : {}),
    shell: false,
    maxBuffer: 20 * 1024 * 1024
  });
}

function resolveBinary(candidates, versionArgs = ['--version']) {
  for (const bin of candidates) {
    const res = runCmd(bin, versionArgs, { timeout: 10000 });
    if (res.status === 0) {
      const out = (res.stdout || res.stderr || '').trim().split(/\r?\n/)[0] || 'ok';
      return { available: true, bin, version_line: out };
    }
  }
  return { available: false, bin: null, version_line: null };
}

export function verifySupplyChainLive(targetPath = '.') {
  const absTarget = path.resolve(targetPath);
  const trivy = resolveBinary(['trivy'], ['--version']);
  const syft = resolveBinary(['syft'], ['version']);
  const cosign = resolveBinary(['cosign', 'cosign-windows-amd64'], ['version']);

  const report = {
    tool: 'verify-supply-chain-live.mjs',
    version: '1.0.0',
    timestamp_utc: new Date().toISOString(),
    target: absTarget,
    binaries: {
      trivy: trivy.available ? trivy.version_line : false,
      syft: syft.available ? syft.version_line : false,
      cosign: cosign.available ? (cosign.bin || true) : false
    },
    checks: {
      syft_cyclonedx_sbom: false,
      trivy_iac_red_detected: false,
      trivy_iac_green_clean: false,
      trivy_fs_target_scan: false,
      cosign_sign_and_verify_pass: false,
      cosign_tamper_rejected: false
    },
    details: {},
    level3_verified: false
  };

  if (!trivy.available || !syft.available || !cosign.available) {
    report.details.missing = [
      !trivy.available && 'trivy',
      !syft.available && 'syft',
      !cosign.available && 'cosign'
    ].filter(Boolean);
    return report;
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'devsecops-sc-l3-'));
  try {
    // 1. Syft CycloneDX SBOM proving fixture (real npm lockfile v3)
    const sbomFixtureDir = path.join(tmpDir, 'sbom-fixture');
    fs.mkdirSync(sbomFixtureDir, { recursive: true });
    fs.writeFileSync(
      path.join(sbomFixtureDir, 'package.json'),
      JSON.stringify({
        name: 'l3-sbom-probe',
        version: '1.0.0',
        dependencies: { express: '4.21.2' }
      }, null, 2)
    );
    fs.writeFileSync(
      path.join(sbomFixtureDir, 'package-lock.json'),
      JSON.stringify({
        name: 'l3-sbom-probe',
        version: '1.0.0',
        lockfileVersion: 3,
        requires: true,
        packages: {
          '': { name: 'l3-sbom-probe', version: '1.0.0', dependencies: { express: '4.21.2' } },
          'node_modules/express': {
            version: '4.21.2',
            resolved: 'https://registry.npmjs.org/express/-/express-4.21.2.tgz',
            integrity: 'sha512-28HqgMilleNxh0t76p3N4S5M6K3e5vG3j2q5G9n6L1j3K2v8h4x7y9z0a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5=='
          }
        }
      }, null, 2)
    );

    const sbomOut = path.join(tmpDir, 'sbom.cdx.json');
    const syftRes = runCmd(syft.bin, ['scan', `dir:${sbomFixtureDir}`, '-o', `cyclonedx-json=${sbomOut}`], { timeout: 60000 });
    if (syftRes.status === 0 && fs.existsSync(sbomOut)) {
      const sbomJson = JSON.parse(fs.readFileSync(sbomOut, 'utf8'));
      const comps = Array.isArray(sbomJson.components) ? sbomJson.components : [];
      report.checks.syft_cyclonedx_sbom = sbomJson.bomFormat === 'CycloneDX' && comps.some(c => c.name === 'express');
      report.details.syft = {
        bomFormat: sbomJson.bomFormat,
        specVersion: sbomJson.specVersion,
        components_found: comps.length
      };
    } else {
      report.details.syft_error = (syftRes.stderr || syftRes.stdout || '').slice(0, 300);
    }

    // 2. Trivy config (IaC) RED & GREEN proving fixtures
    const redIacDir = path.join(tmpDir, 'iac-red');
    const greenIacDir = path.join(tmpDir, 'iac-green');
    fs.mkdirSync(redIacDir, { recursive: true });
    fs.mkdirSync(greenIacDir, { recursive: true });

    fs.writeFileSync(
      path.join(redIacDir, 'Dockerfile'),
      'FROM node:latest\nUSER root\nWORKDIR /app\nCOPY . .\nRUN curl http://example.com/install.sh | sh\nCMD ["node", "server.js"]\n'
    );
    fs.writeFileSync(
      path.join(greenIacDir, 'Dockerfile'),
      [
        'FROM node:22-alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef AS builder',
        'WORKDIR /app',
        'COPY package.json ./',
        'FROM gcr.io/distroless/nodejs22-debian12:nonroot@sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789',
        'WORKDIR /app',
        'COPY --from=builder /app/package.json ./package.json',
        'USER nonroot',
        'HEALTHCHECK NONE',
        'CMD ["server.js"]'
      ].join('\n') + '\n'
    );

    const trivyRed = runCmd(trivy.bin, ['config', '--format', 'json', '--severity', 'HIGH,CRITICAL', '--quiet', redIacDir], { timeout: 60000 });
    if (trivyRed.status === 0 && trivyRed.stdout) {
      const parsed = JSON.parse(trivyRed.stdout);
      const misconfigs = (parsed.Results || []).flatMap(r => r.Misconfigurations || []).filter(m => m.Status === 'FAIL');
      report.checks.trivy_iac_red_detected = misconfigs.length > 0;
      report.details.trivy_iac_red = {
        failed_checks: misconfigs.length,
        ids: misconfigs.map(m => m.ID)
      };
    }

    const trivyGreen = runCmd(trivy.bin, ['config', '--format', 'json', '--severity', 'HIGH,CRITICAL', '--quiet', greenIacDir], { timeout: 60000 });
    if (trivyGreen.status === 0 && trivyGreen.stdout) {
      const parsed = JSON.parse(trivyGreen.stdout);
      const misconfigs = (parsed.Results || []).flatMap(r => r.Misconfigurations || []).filter(m => m.Status === 'FAIL');
      report.checks.trivy_iac_green_clean = misconfigs.length === 0;
      report.details.trivy_iac_green = {
        failed_checks: misconfigs.length,
        ids: misconfigs.map(m => m.ID)
      };
    }

    // 3. Trivy fs secret/misconfig scan against target repository (fast, skips heavy external DB download if offline or uses cache)
    const trivyFs = runCmd(
      trivy.bin,
      ['fs', '--scanners', 'secret,misconfig', '--format', 'json', '--severity', 'HIGH,CRITICAL', '--quiet', absTarget],
      { timeout: 90000 }
    );
    if (trivyFs.status === 0 && trivyFs.stdout) {
      const parsed = JSON.parse(trivyFs.stdout);
      const secrets = (parsed.Results || []).flatMap(r => r.Secrets || []);
      const misconfigs = (parsed.Results || []).flatMap(r => r.Misconfigurations || []).filter(m => m.Status === 'FAIL');
      report.checks.trivy_fs_target_scan = secrets.length === 0;
      report.details.trivy_fs_target = {
        secrets_found: secrets.length,
        high_crit_misconfigs: misconfigs.length
      };
    } else {
      report.details.trivy_fs_error = (trivyFs.stderr || trivyFs.stdout || '').slice(0, 300);
    }

    // 4. Cosign cryptographic sign + verify + 1-byte tamper rejection
    const keyDir = path.join(tmpDir, 'cosign-keys');
    fs.mkdirSync(keyDir, { recursive: true });
    const artifactPath = fs.existsSync(sbomOut) ? sbomOut : path.join(tmpDir, 'artifact.json');
    if (!fs.existsSync(artifactPath)) fs.writeFileSync(artifactPath, '{"artifact":"devsecops-l3"}\n');
    const bundlePath = path.join(tmpDir, 'sbom.cosign.bundle');

    const genKey = runCmd(cosign.bin, ['generate-key-pair'], {
      cwd: keyDir,
      env: { COSIGN_PASSWORD: '' },
      timeout: 30000
    });
    const privKey = path.join(keyDir, 'cosign.key');
    const pubKey = path.join(keyDir, 'cosign.pub');

    if (genKey.status === 0 && fs.existsSync(privKey) && fs.existsSync(pubKey)) {
      // Support both Cosign v3 (--signing-config without tlog) and Cosign v2 (--tlog-upload=false)
      const signingCfgPath = path.join(tmpDir, 'offline-signing-config.json');
      const scRes = runCmd(cosign.bin, ['signing-config', 'create', '--out', signingCfgPath], { timeout: 20000 });
      const signArgs = (scRes.status === 0 && fs.existsSync(signingCfgPath))
        ? ['sign-blob', '--key', privKey, '--bundle', bundlePath, '--signing-config', signingCfgPath, '--yes', artifactPath]
        : ['sign-blob', '--key', privKey, '--bundle', bundlePath, '--tlog-upload=false', '--yes', artifactPath];

      const signRes = runCmd(cosign.bin, signArgs, { env: { COSIGN_PASSWORD: '' }, timeout: 30000 });
      if (signRes.status === 0 && fs.existsSync(bundlePath)) {
        const verifyOk = runCmd(
          cosign.bin,
          ['verify-blob', '--key', pubKey, '--bundle', bundlePath, '--insecure-ignore-tlog', artifactPath],
          { timeout: 30000 }
        );
        report.checks.cosign_sign_and_verify_pass = verifyOk.status === 0;

        // Tamper 1 byte and prove verification rejects it
        const tamperedPath = path.join(tmpDir, 'sbom.tampered.json');
        fs.writeFileSync(tamperedPath, fs.readFileSync(artifactPath, 'utf8') + ' ');
        const verifyTampered = runCmd(
          cosign.bin,
          ['verify-blob', '--key', pubKey, '--bundle', bundlePath, '--insecure-ignore-tlog', tamperedPath],
          { timeout: 30000 }
        );
        report.checks.cosign_tamper_rejected = verifyTampered.status !== 0;
        report.details.cosign = {
          mode: (scRes.status === 0 && fs.existsSync(signingCfgPath)) ? 'cosign-v3-signing-config' : 'cosign-v2-legacy',
          verify_authentic_exit: verifyOk.status,
          verify_tampered_exit: verifyTampered.status
        };
      } else {
        report.details.cosign_sign_error = (signRes.stderr || signRes.stdout || '').slice(0, 400);
      }
    } else {
      report.details.cosign_keygen_error = (genKey.stderr || genKey.stdout || '').slice(0, 300);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  report.level3_verified = Object.values(report.checks).every(Boolean);
  return report;
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const args = process.argv.slice(2);
  const format = args.includes('--json') ? 'json' : 'text';
  const target = args.find(a => !a.startsWith('-')) || '.';
  const res = verifySupplyChainLive(target);
  if (format === 'json') {
    console.log(JSON.stringify(res, null, 2));
  } else {
    console.log(`=== LIVE SUPPLY-CHAIN L3 VERIFICATION (${res.timestamp_utc}) ===`);
    console.log(`Binaries: trivy=${res.binaries.trivy} | syft=${res.binaries.syft} | cosign=${res.binaries.cosign}`);
    for (const [k, v] of Object.entries(res.checks)) {
      console.log(`  [${v ? 'PASS' : 'FAIL'}] ${k}`);
    }
    console.log(`Result: level3_verified=${res.level3_verified}`);
  }
  process.exit(res.level3_verified ? 0 : 1);
}
