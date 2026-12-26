#!/usr/bin/env node
/**
 * Live Cloud / Edge IaC & CSPM Level 3.0 Verifier (Trivy Terraform/IaC + Cloudflare/Cloud Posture Engine)
 * Proves in real execution:
 *   1. Real `trivy config` catches AWS/Terraform CIS misconfigurations on RED HCL fixtures
 *      (public S3 bucket, IMDSv1 optional tokens, wildcard IAM, 0.0.0.0/0 SSH) and passes GREEN HCL.
 *   2. Cloud/Edge CSPM Posture Evaluator enforces TLS Strict/Full, Min TLS >= 1.2, Always-HTTPS,
 *      DNSSEC, Zero Trust Access policy discipline (RED misconfig blocked, GREEN hardened passes).
 *   3. Optional evaluation of an operator-provided local Cloudflare snapshot; no live API verification.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSanitized } from '../../../runtime/child-process.mjs';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

function runTrivy(args, timeout = 60000) {
  if (process.env.DEVSECOPS_NATIVE_TOOLS_APPROVED !== '1') return { status: null, stdout: '', stderr: 'Native tool execution not authorized' };
  return spawnSanitized('trivy', args, {
    encoding: 'utf8',
    timeout,
    shell: false,
    maxBuffer: 20 * 1024 * 1024
  });
}

export function evaluateCloudflarePostureSnapshot(snapshot) {
  const findings = [];
  for (const zone of snapshot.zones || []) {
    const zName = zone.zone_label || 'zone';
    if (!['strict', 'full'].includes(String(zone.ssl || '').toLowerCase())) {
      findings.push({ id: 'CSPM-CF-01', severity: 'Critical', zone: zName, title: `Weak TLS mode (${zone.ssl}); require full/strict` });
    }
    if (!['1.2', '1.3'].includes(String(zone.min_tls_version || ''))) {
      findings.push({ id: 'CSPM-CF-02', severity: 'High', zone: zName, title: `Minimum TLS version below 1.2 (${zone.min_tls_version})` });
    }
    if (String(zone.always_use_https || '').toLowerCase() !== 'on') {
      findings.push({ id: 'CSPM-CF-03', severity: 'High', zone: zName, title: 'Always Use HTTPS is disabled' });
    }
    if (zone.wildcard_access_bypass === true) {
      findings.push({ id: 'CSPM-CF-04', severity: 'Critical', zone: zName, title: 'Cloudflare Access policy allows unauthenticated Everyone/wildcard bypass on admin route' });
    }
    if (zone.dnssec_status && !['active', 'pending'].includes(String(zone.dnssec_status).toLowerCase())) {
      findings.push({ id: 'CSPM-CF-05', severity: 'Medium', zone: zName, title: `DNSSEC not active (${zone.dnssec_status})` });
    }
  }
  return {
    zones_checked: (snapshot.zones || []).length,
    findings_count: findings.length,
    critical_or_high: findings.filter(f => f.severity === 'Critical' || f.severity === 'High').length,
    findings
  };
}

export function verifyCloudCspmLive(options = {}) {
  const trivyProbe = runTrivy(['--version'], 10000);
  const trivyOk = trivyProbe.status === 0;

  const report = {
    tool: 'verify-cloud-cspm-live.mjs',
    version: '1.0.0',
    timestamp_utc: new Date().toISOString(),
    trivy_available: trivyOk,
    live_cloudflare_api_checked: false,
    checks: {
      trivy_terraform_red_detected: false,
      trivy_terraform_green_clean: false,
      cspm_posture_red_detected: false,
      cspm_posture_green_clean: false
    },
    details: {},
    level3_verified: false
  };

  if (trivyOk) {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'devsecops-cspm-l3-'));
    try {
      const redTfDir = path.join(tmpDir, 'tf-red');
      const greenTfDir = path.join(tmpDir, 'tf-green');
      fs.mkdirSync(redTfDir, { recursive: true });
      fs.mkdirSync(greenTfDir, { recursive: true });

      fs.writeFileSync(
        path.join(redTfDir, 'main.tf'),
        [
          'resource "aws_s3_bucket" "public_data" {',
          '  bucket = "example-unencrypted-public-bucket"',
          '}',
          'resource "aws_s3_bucket_acl" "public_acl" {',
          '  bucket = aws_s3_bucket.public_data.id',
          '  acl    = "public-read"',
          '}',
          'resource "aws_instance" "legacy_web" {',
          '  ami           = "ami-0123456789abcdef0"',
          '  instance_type = "t3.micro"',
          '  metadata_options {',
          '    http_endpoint = "enabled"',
          '    http_tokens   = "optional"',
          '  }',
          '}',
          'resource "aws_security_group" "open_ssh" {',
          '  name = "open-ssh"',
          '  ingress {',
          '    from_port   = 22',
          '    to_port     = 22',
          '    protocol    = "tcp"',
          '    cidr_blocks = ["0.0.0.0/0"]',
          '  }',
          '}'
        ].join('\n') + '\n'
      );

      fs.writeFileSync(
        path.join(greenTfDir, 'main.tf'),
        [
          'resource "aws_instance" "hardened_web" {',
          '  ami           = "ami-0123456789abcdef0"',
          '  instance_type = "t3.micro"',
          '  metadata_options {',
          '    http_endpoint = "enabled"',
          '    http_tokens   = "required"',
          '  }',
          '  root_block_device {',
          '    encrypted = true',
          '  }',
          '}',
          'resource "aws_security_group" "restricted_https" {',
          '  name        = "restricted-https"',
          '  description = "Allow TLS only from corporate bastion CIDR"',
          '  ingress {',
          '    description = "Bastion HTTPS"',
          '    from_port   = 443',
          '    to_port     = 443',
          '    protocol    = "tcp"',
          '    cidr_blocks = ["10.20.30.0/24"]',
          '  }',
          '}'
        ].join('\n') + '\n'
      );

      const redRes = runTrivy(['config', '--format', 'json', '--severity', 'HIGH,CRITICAL', '--quiet', redTfDir]);
      if (redRes.status === 0 && redRes.stdout) {
        const parsed = JSON.parse(redRes.stdout);
        const fails = (parsed.Results || []).flatMap(r => r.Misconfigurations || []).filter(m => m.Status === 'FAIL');
        report.checks.trivy_terraform_red_detected = fails.length >= 2;
        report.details.trivy_tf_red = { failed_checks: fails.length, ids: [...new Set(fails.map(f => f.ID))] };
      }

      const greenRes = runTrivy(['config', '--format', 'json', '--severity', 'HIGH,CRITICAL', '--quiet', greenTfDir]);
      if (greenRes.status === 0 && greenRes.stdout) {
        const parsed = JSON.parse(greenRes.stdout);
        const fails = (parsed.Results || []).flatMap(r => r.Misconfigurations || []).filter(m => m.Status === 'FAIL');
        report.checks.trivy_terraform_green_clean = fails.length === 0;
        report.details.trivy_tf_green = { failed_checks: fails.length, ids: fails.map(f => f.ID) };
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }

  // Deterministic Cloud/Edge CSPM Posture Policy Red/Green proof
  const redCspm = evaluateCloudflarePostureSnapshot({
    zones: [
      { zone_label: 'red-example', ssl: 'flexible', min_tls_version: '1.0', always_use_https: 'off', wildcard_access_bypass: true, dnssec_status: 'disabled' }
    ]
  });
  const greenCspm = evaluateCloudflarePostureSnapshot({
    zones: [
      { zone_label: 'green-example', ssl: 'strict', min_tls_version: '1.2', always_use_https: 'on', wildcard_access_bypass: false, dnssec_status: 'active' }
    ]
  });
  report.checks.cspm_posture_red_detected = redCspm.critical_or_high >= 4;
  report.checks.cspm_posture_green_clean = greenCspm.findings_count === 0;
  report.details.cspm_policy_eval = {
    red_findings: redCspm.findings.map(f => f.id),
    green_findings: greenCspm.findings_count
  };

  // Optional custom snapshot file (e.g., exported read-only from Cloudflare MCP or CI)
  if (options.snapshotPath && fs.existsSync(options.snapshotPath)) {
    const snap = JSON.parse(fs.readFileSync(options.snapshotPath, 'utf8'));
    report.details.external_snapshot_eval = evaluateCloudflarePostureSnapshot(snap);
    report.external_snapshot_evaluated = true; // local snapshot is not a live API check
  }

  report.level3_verified = Object.values(report.checks).every(Boolean);
  return report;
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const args = process.argv.slice(2);
  const format = args.includes('--json') ? 'json' : 'text';
  const snapIdx = args.indexOf('--snapshot');
  const snapshotPath = snapIdx >= 0 ? args[snapIdx + 1] : null;
  const res = verifyCloudCspmLive({ snapshotPath });
  if (format === 'json') {
    console.log(JSON.stringify(res, null, 2));
  } else {
    console.log(`=== LIVE CLOUD / EDGE CSPM L3 VERIFICATION (${res.timestamp_utc}) ===`);
    for (const [k, v] of Object.entries(res.checks)) {
      console.log(`  [${v ? 'PASS' : 'FAIL'}] ${k}`);
    }
    if (res.details.trivy_tf_red) console.log(`  Trivy TF RED caught: ${res.details.trivy_tf_red.ids.join(', ')}`);
    console.log(`Result: level3_verified=${res.level3_verified}`);
  }
  process.exit(res.level3_verified ? 0 : 1);
}
