#!/usr/bin/env node
/**
 * Multi-Cloud & Edge IaC Security Auditor (Cloudflare Workers + Terraform/HCL) — A0 Read-Only
 * Controls: CF-01..CF-04 (Cloudflare Workers/MCP/AI Gateway) & TF-01..TF-04 (Terraform IAM/Storage/SG/IMDSv2).
 * Zero external dependencies.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const SKIP_DIRS = new Set(['.git', 'node_modules', 'dist', 'build', '.next', 'coverage', '.terraform']);

function walkFiles(dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  const st = fs.statSync(dir);
  if (st.isFile()) { out.push(dir); return out; }
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    if (SKIP_DIRS.has(e.name)) continue;
    const full = path.join(dir, e.name);
    if (e.isDirectory()) walkFiles(full, out);
    else if (e.isFile()) out.push(full);
  }
  return out;
}

export function auditCloudIac(targetPath) {
  const abs = path.resolve(targetPath);
  const files = walkFiles(abs);
  const rel = (f) => path.relative(abs, f).replace(/\\/g, '/') || path.basename(f);
  const findings = [];
  let wranglerFiles = 0;
  let terraformFiles = 0;

  const push = (data) => findings.push({ status: 'Validated', ...data });

  // Detect wrangler presence & outbound fetch() upfront (order-independent)
  const hasWranglerConfig = files.some(f => /^wrangler\.(?:jsonc|json|toml)$/i.test(path.basename(f)));
  let workerUsesFetch = false;
  for (const f of files) {
    if (/\.(js|mjs|ts)$/i.test(f)) {
      let st;
      try { st = fs.statSync(f); } catch { continue; }
      if (st.size <= 256 * 1024 && /\bfetch\s*\(/.test(fs.readFileSync(f, 'utf8'))) {
        workerUsesFetch = true;
        break;
      }
    }
  }

  for (const file of files) {
    const base = path.basename(file);
    const relPath = rel(file);
    const ext = path.extname(file).toLowerCase();

    // ---------------- Cloudflare Wrangler (wrangler.jsonc / wrangler.toml) ----------------
    if (/^wrangler\.(?:jsonc|json|toml)$/i.test(base)) {
      wranglerFiles++;
      const text = fs.readFileSync(file, 'utf8');

      // CF-01: Hardcoded secret inside vars block
      const varsBlock = text.match(/(?:"vars"\s*:\s*\{[\s\S]*?\}|\[vars\][\s\S]*?(?=\n\[|$))/i);
      if (varsBlock && /(SECRET|TOKEN|PASSWORD|API_KEY|PRIVATE_KEY)\s*["']?\s*[:=]\s*["'][^"']{6,}["']/i.test(varsBlock[0])) {
        push({
          control: 'CF-01',
          severity: 'Critical',
          file: relPath,
          title: `Hardcoded secret in Cloudflare Wrangler vars (${relPath})`,
          evidence: 'Secret/API key literal defined inside plain wrangler vars block (value redacted).',
          remediation: 'Remove secret from wrangler vars and store using `npx wrangler secret put <NAME>`.'
        });
      }

      // CF-02: Missing global_fetch_strictly_public when Worker performs outbound fetch
      if (workerUsesFetch && !/global_fetch_strictly_public/i.test(text)) {
        push({
          control: 'CF-02',
          severity: 'Medium',
          file: relPath,
          title: `Cloudflare Worker missing global_fetch_strictly_public SSRF flag (${relPath})`,
          evidence: 'Worker codebase calls fetch() without enabling compatibility flag global_fetch_strictly_public.',
          remediation: 'Add "global_fetch_strictly_public" to compatibility_flags to harden outbound Worker fetches against SSRF.'
        });
      }

      // CF-03: Missing observability logs OR traces (official Cloudflare rule: top-level enabled alone does not enable traces), or missing limits.cpu_ms
      if (!/observability[\s\S]{0,120}?enabled["']?\s*[:=]\s*true/i.test(text)) {
        push({
          control: 'CF-03',
          severity: 'Low',
          file: relPath,
          title: `Cloudflare Worker observability logs disabled or unset (${relPath})`,
          evidence: 'wrangler config does not enable observability.enabled = true.',
          remediation: 'Enable observability: { enabled: true, traces: { enabled: true } } for edge security telemetry and tracing.'
        });
      } else if (!/traces["']?\s*[:=]\s*\{[\s\S]{0,60}?enabled["']?\s*[:=]\s*true|\[observability\.traces\][\s\S]{0,60}?enabled\s*=\s*true/i.test(text)) {
        push({
          control: 'CF-03',
          severity: 'Low',
          file: relPath,
          title: `Cloudflare Worker observability traces not enabled (${relPath})`,
          evidence: 'observability.enabled is true, but observability.traces.enabled is not set (top-level alone does not enable traces).',
          remediation: 'Add traces: { enabled: true, head_sampling_rate: 0.1 } inside observability per official Cloudflare Workers defaults.'
        });
      }
      if (!/"limits"\s*:|\[limits\]/i.test(text)) {
        push({
          control: 'CF-03',
          severity: 'Low',
          file: relPath,
          title: `Cloudflare Worker missing explicit CPU execution limits (${relPath})`,
          evidence: 'wrangler config does not specify limits.cpu_ms bound.',
          remediation: 'Configure limits: { cpu_ms: 50 } (or service-appropriate ceiling) to mitigate algorithmic DoS.'
        });
      }
    }

    // ---------------- CF-05: Cloudflare Worker Runtime Security Anti-Patterns (when repo has wrangler config) ----------------
    if (hasWranglerConfig && /\.(js|mjs|ts)$/i.test(base) && !/(?:^|\/)(?:test|tests|__tests__|dist|frontend)\//i.test(relPath)) {
      const code = fs.readFileSync(file, 'utf8');
      if (/\bpassThroughOnException\s*\(\s*\)/.test(code)) {
        push({
          control: 'CF-05',
          severity: 'High',
          file: relPath,
          title: `Fail-open ctx.passThroughOnException() used in Worker (${relPath})`,
          evidence: 'Worker invokes passThroughOnException(), silently bypassing Worker security logic to origin on exceptions.',
          remediation: 'Remove ctx.passThroughOnException() and use explicit try/catch with structured JSON error responses.'
        });
      }
      if (/(?:token|secret|nonce|session|key|csrf)\w*\s*=\s*[^\n]*\bMath\.random\s*\(/i.test(code)) {
        push({
          control: 'CF-05',
          severity: 'High',
          file: relPath,
          title: `Insecure Math.random() used for security token/secret in Worker (${relPath})`,
          evidence: 'Predictable Math.random() assigned to security-sensitive identifier.',
          remediation: 'Replace with crypto.randomUUID() or crypto.getRandomValues() per Cloudflare Workers Web Crypto guidance.'
        });
      }
    }

    // ---------------- Terraform / HCL (*.tf) ----------------
    if (ext === '.tf') {
      terraformFiles++;
      const text = fs.readFileSync(file, 'utf8');

      // TF-01: IAM wildcards
      if (/(?:Action|actions)\s*=\s*(?:\[\s*["']\*["']\s*\]|["']\*["'])/i.test(text) || /Resource\s*=\s*["']\*["']/i.test(text)) {
        push({
          control: 'TF-01',
          severity: 'Critical',
          file: relPath,
          title: `Over-privileged Terraform IAM wildcard (*) policy in ${relPath}`,
          evidence: 'IAM policy grants wildcard Action="*" or Resource="*".',
          remediation: 'Scope IAM policies strictly to minimal actions and exact resource ARNs/IDs.'
        });
      }

      // TF-02: Public storage buckets
      if (/acl\s*=\s*["']public-read(?:-write)?["']/i.test(text) || /block_public_acls\s*=\s*false/i.test(text) || /member\s*=\s*["']allUsers["']/i.test(text)) {
        push({
          control: 'TF-02',
          severity: 'Critical',
          file: relPath,
          title: `Public cloud storage bucket exposure in ${relPath}`,
          evidence: 'Storage resource allows public-read ACL, disables block_public_acls, or grants allUsers.',
          remediation: 'Enforce private buckets with block_public_acls/block_public_policy = true and explicit IAM access.'
        });
      }

      // TF-03: Open 0.0.0.0/0 on SSH/RDP/DB ports
      if (/0\.0\.0\.0\/0/.test(text) && /(?:from_port|to_port)\s*=\s*(?:22|3389|5432|3306|27017|6379)\b/.test(text)) {
        push({
          control: 'TF-03',
          severity: 'Critical',
          file: relPath,
          title: `Management or database port exposed to 0.0.0.0/0 in ${relPath}`,
          evidence: 'Security group permits 0.0.0.0/0 on SSH/RDP/database port.',
          remediation: 'Restrict ingress strictly to Zero Trust VPN/bastion CIDRs or private VPC subnets.'
        });
      }

      // TF-04: IMDSv1 or unencrypted disk/DB
      if (/http_tokens\s*=\s*["']optional["']/i.test(text) || /(?:encrypted|storage_encrypted)\s*=\s*false/i.test(text)) {
        push({
          control: 'TF-04',
          severity: 'High',
          file: relPath,
          title: `IMDSv1 enabled or storage encryption disabled in ${relPath}`,
          evidence: 'Terraform resource sets http_tokens="optional" or encrypted/storage_encrypted=false.',
          remediation: 'Enforce metadata_options { http_tokens = "required" } (IMDSv2) and encrypted = true with KMS.'
        });
      }
    }
  }

  return {
    tool: 'audit-cloud-iac.mjs',
    version: '1.0.0',
    mode: 'A0_OBSERVE_READONLY',
    target: abs,
    timestamp_utc: new Date().toISOString(),
    wrangler_files: wranglerFiles,
    terraform_files: terraformFiles,
    findings_count: findings.length,
    findings
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const args = process.argv.slice(2);
  let target = '.';
  let format = 'text';
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--format' && args[i + 1]) format = args[++i];
    else if (!args[i].startsWith('-')) target = args[i];
  }
  const report = auditCloudIac(target);
  if (format === 'json') console.log(JSON.stringify(report, null, 2));
  else {
    console.log(`=== A0 CLOUD & EDGE IAC AUDIT (${report.timestamp_utc}) ===`);
    console.log(`Target: ${report.target} | Wrangler: ${report.wrangler_files} | Terraform: ${report.terraform_files} | Findings: ${report.findings_count}`);
    for (const f of report.findings) {
      console.log(`  [${f.control} ${f.severity}] ${f.file} — ${f.title}`);
    }
    if (report.findings.length === 0) console.log('  OK: Zero Cloud/Edge IaC findings detected.');
  }
}
