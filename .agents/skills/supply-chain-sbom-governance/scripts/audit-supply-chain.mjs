#!/usr/bin/env node
/**
 * Enterprise Supply-Chain, Secret Hygiene, License & CycloneDX 1.5 SBOM Auditor (A0 Read-Only)
 * Controls: SC-01 (Lockfile/Deps), SC-02 (Lifecycle Hooks), SC-03 (Secrets/.env), SC-04 (Licenses), SC-05 (SBOM).
 * Zero external dependencies.
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSanitized } from '../../../runtime/child-process.mjs';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const SCHEMA_PATH = path.resolve(__dirname, '..', 'assets', 'supply-chain-finding.schema.json');

const SKIP_DIRS = new Set(['.git', 'node_modules', 'dist', 'build', '.next', 'coverage', '__pycache__', '.venv', 'venv', 'out', 'target']);
const BINARY_EXTS = new Set(['.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.pdf', '.zip', '.gz', '.tar', '.exe', '.dll', '.so', '.dylib', '.woff', '.woff2', '.ttf', '.mp3', '.wav', '.mp4', '.sqlite', '.db', '.bin', '.pt', '.safetensors']);

const SECRET_RULES = [
  { name: 'AWS Access Key ID', re: /\b(AKIA[0-9A-Z]{16})\b/g, severity: 'Critical' },
  { name: 'GitHub Personal Access Token', re: /\b(gh[pousr]_[A-Za-z0-9_]{24,})\b/g, severity: 'Critical' },
  { name: 'Private Key Material', re: /(-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----)/g, severity: 'Critical' },
  { name: 'Anthropic / OpenAI Live API Key', re: /\b(sk-(?:ant-api03-|proj-|live-)[A-Za-z0-9_-]{20,})\b/g, severity: 'Critical' },
  { name: 'Stripe Live Secret Key', re: /\b(sk_live_[0-9a-zA-Z]{20,})\b/g, severity: 'Critical' },
  { name: 'Database URL with Inline Password', re: /\b((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s"'`]+:([^@\s"'`]{4,})@[^\s"'`]+)/gi, severity: 'High' }
];

const PLACEHOLDER_RE = /(example|changeme|your[_-]|replace[_-]|placeholder|dummy|fake|test[_-]?key|redacted|localhost|127\.0\.0\.1|xxxx|0000|<[^>]+>|\$\{)/i;
const EXAMPLE_FILE_RE = /(?:^|\.)(example|sample|template|dist)(?:\.[^.]+)?$/i;
const SUSPICIOUS_HOOK_RE = /(curl\s+|wget\s+|powershell|iwr\s+|invoke-webrequest|bash\s+-c|sh\s+-c|eval\s*\(|base64\s+-d|\/dev\/tcp|nc\s+-e|python\s+-c)/i;
const COPYLEFT_RE = /\b(AGPL|GPL-2\.0|GPL-3\.0|SSPL)/i;

function shannonEntropy(str) {
  if (!str) return 0;
  const freq = {};
  for (const ch of str) freq[ch] = (freq[ch] || 0) + 1;
  let ent = 0;
  for (const c of Object.values(freq)) {
    const p = c / str.length;
    ent -= p * Math.log2(p);
  }
  return ent;
}

function walkFiles(dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  const st = fs.lstatSync(dir);
  if (st.isSymbolicLink()) return out;
  if (st.isFile()) { out.push(dir); return out; }
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    if (SKIP_DIRS.has(e.name)) continue;
    const full = path.join(dir, e.name);
    if (e.isDirectory()) walkFiles(full, out);
    else if (e.isFile()) out.push(full);
  }
  return out;
}

function validateFinding(f, schema) {
  const errs = [];
  for (const r of schema.required) {
    if (!(r in f) || f[r] === undefined || f[r] === null) errs.push(`missing ${r}`);
  }
  for (const [k, def] of Object.entries(schema.properties)) {
    if (!(k in f) || f[k] === undefined) continue;
    const v = f[k];
    if (def.type === 'string') {
      if (typeof v !== 'string') errs.push(`${k} not string`);
      else {
        if (def.minLength && v.length < def.minLength) errs.push(`${k} too short`);
        if (def.pattern && !new RegExp(def.pattern).test(v)) errs.push(`${k} bad pattern: ${v}`);
        if (def.enum && !def.enum.includes(v)) errs.push(`${k} bad enum: ${v}`);
      }
    } else if (def.type === 'integer') {
      if (!Number.isInteger(v) || (def.minimum !== undefined && v < def.minimum)) errs.push(`${k} bad int`);
    } else if (def.type === 'array') {
      if (!Array.isArray(v) || (def.minItems && v.length < def.minItems)) errs.push(`${k} bad array`);
    }
  }
  return errs;
}

export function auditSupplyChain(targetPath, options = {}) {
  const absTarget = path.resolve(targetPath);
  const files = walkFiles(absTarget);
  const rel = (f) => path.relative(absTarget, f).replace(/\\/g, '/') || path.basename(f);
  const findings = [];
  const seq = {};
  const add = (control, data) => {
    seq[control] = (seq[control] || 0) + 1;
    findings.push({
      id: `${control}-${String(seq[control]).padStart(2, '0')}`,
      control,
      ...data
    });
  };

  const sbomComponents = new Map();
  let lockfilesScanned = 0;
  let packageJsonsScanned = 0;
  let existingSbomFiles = 0;
  let secretFilesScanned = 0;
  let secretFilesSkipped = 0;

  for (const file of files) {
    const base = path.basename(file);
    const relPath = rel(file);
    const ext = path.extname(file).toLowerCase();

    if (/sbom.*\.(json|xml)$/i.test(base) || /\.cdx\.json$/i.test(base) || /\.spdx\.json$/i.test(base)) {
      existingSbomFiles++;
    }

    // SC-03: Committed/unignored .env file (non-example)
    if (/^\.env(\..+)?$/i.test(base) && !/\.(example|sample|template|dist|schema)$/i.test(base)) {
      const isGitRepo = fs.existsSync(path.join(absTarget, '.git'));
      let isTrackedInGit = false;
      let isIgnoredByGit = false;
      if (isGitRepo) {
        const tracked = spawnSanitized('git', ['-C', absTarget, 'ls-files', '--error-unmatch', relPath], { encoding: 'utf8', timeout: 3000 });
        isTrackedInGit = tracked.status === 0;
        const ignored = spawnSanitized('git', ['-C', absTarget, 'check-ignore', '-q', relPath], { encoding: 'utf8', timeout: 3000 });
        isIgnoredByGit = ignored.status === 0;
      } else {
        // Non-git folder: check local .gitignore if present
        const giPath = path.join(absTarget, '.gitignore');
        if (fs.existsSync(giPath)) {
          const giText = fs.readFileSync(giPath, 'utf8');
          isIgnoredByGit = /^\.env(\*|\.\*)?\s*$/m.test(giText);
        }
      }
      if (isTrackedInGit || !isIgnoredByGit) {
        add('SC-03', {
          title: isTrackedInGit ? `Git-tracked environment file (${relPath})` : `Unignored environment file (${relPath})`,
          severity: isTrackedInGit ? 'Critical' : 'High',
          status: 'Validated',
          file: relPath,
          redacted_evidence: isTrackedInGit
            ? `Environment file is actively tracked in Git index: ${relPath} (contents redacted).`
            : `Environment file present without .gitignore protection: ${relPath} (contents redacted).`,
          remediation: 'Remove .env from Git tracking (git rm --cached), add .env* to .gitignore, keep only .env.example, and rotate exposed credentials.',
          frameworks: ['NIST SSDF PS.1', 'OWASP CICD-SEC-6', 'MITRE ATT&CK T1552.001']
        });
      }
    }

    // SC-01, SC-02, SC-04: package.json
    if (base === 'package.json') {
      packageJsonsScanned++;
      try {
        const pkg = JSON.parse(fs.readFileSync(file, 'utf8'));
        const allDeps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
        for (const [dep, ver] of Object.entries(allDeps)) {
          const v = String(ver || '').trim();
          if (v === '*' || v === 'latest' || /^http:\/\//i.test(v) || /^git\+http:\/\//i.test(v)) {
            add('SC-01', {
              title: `Unsafe or unpinned dependency spec for ${dep} in ${relPath}`,
              severity: 'High',
              status: 'Validated',
              file: relPath,
              redacted_evidence: 'Unsafe dependency specification detected (value withheld).',
              remediation: 'Pin dependency to a semver range backed by an HTTPS+SRI lockfile; never use *, latest, or plaintext http:// URLs.',
              frameworks: ['NIST SSDF PW.4', 'SLSA L2', 'MITRE ATT&CK T1195.001']
            });
          }
        }

        const scripts = pkg.scripts || {};
        for (const hook of ['preinstall', 'install', 'postinstall', 'prepare']) {
          if (typeof scripts[hook] === 'string' && SUSPICIOUS_HOOK_RE.test(scripts[hook])) {
            add('SC-02', {
              title: `Suspicious npm lifecycle hook "${hook}" in ${relPath}`,
              severity: 'Critical',
              status: 'Validated',
              file: relPath,
              redacted_evidence: `Suspicious lifecycle hook ${hook} (command withheld).`,
              remediation: 'Remove remote download/shell-exec lifecycle hooks and enforce npm ci --ignore-scripts in CI builds.',
              frameworks: ['MITRE ATT&CK T1195.002', 'NIST SSDF PW.4', 'OWASP SCVS']
            });
          }
        }

        if (typeof pkg.license === 'string' && COPYLEFT_RE.test(pkg.license)) {
          add('SC-04', {
            title: `Strong copyleft root license (${pkg.license}) in ${relPath}`,
            severity: 'Medium',
            status: 'Validated',
            file: relPath,
            redacted_evidence: 'Strong copyleft license matched (raw metadata withheld).',
            remediation: 'Confirm legal/enterprise approval for copyleft license obligations prior to commercial distribution.',
            frameworks: ['OWASP SCVS L2', 'Enterprise Legal Governance']
          });
        }
      } catch {
        // Ignore invalid JSON
      }
    }

    // SC-01, SC-04, SC-05: package-lock.json
    if (base === 'package-lock.json') {
      lockfilesScanned++;
      try {
        const lock = JSON.parse(fs.readFileSync(file, 'utf8'));
        const pkgs = lock.packages || {};
        let nonHttpsCount = 0;
        let missingSriCount = 0;
        let copyleftDeps = [];
        for (const [pkgPath, meta] of Object.entries(pkgs)) {
          if (!pkgPath || !meta || meta.link) continue;
          const pkgName = meta.name || pkgPath.replace(/^.*node_modules\//, '');
          if (meta.resolved && !String(meta.resolved).startsWith('https://')) nonHttpsCount++;
          if (meta.resolved && (!meta.integrity || !/^sha(256|384|512)-/i.test(meta.integrity))) missingSriCount++;
          if (typeof meta.license === 'string' && COPYLEFT_RE.test(meta.license)) {
            copyleftDeps.push(`${pkgName}@${meta.version || '?'} (${meta.license})`);
          }
          if (pkgName && meta.version && !meta.dev) {
            const key = `${pkgName}@${meta.version}`;
            if (!sbomComponents.has(key)) {
              const comp = {
                type: 'library',
                name: pkgName,
                version: meta.version,
                purl: `pkg:npm/${pkgName.replace(/^@/, '%40')}@${meta.version}`
              };
              if (meta.integrity && /^sha512-/i.test(meta.integrity)) {
                comp.hashes = [{ alg: 'SHA-512', content: Buffer.from(meta.integrity.slice(7), 'base64').toString('hex') }];
              }
              if (meta.license) comp.licenses = [{ license: { id: meta.license } }];
              sbomComponents.set(key, comp);
            }
          }
        }
        if (nonHttpsCount > 0 || missingSriCount > 0) {
          add('SC-01', {
            title: `Lockfile integrity violations in ${relPath}`,
            severity: 'High',
            status: 'Validated',
            file: relPath,
            redacted_evidence: `non_https_urls=${nonHttpsCount}, missing_sri_hashes=${missingSriCount}`,
            remediation: 'Regenerate lockfile over HTTPS registry with full sha512 integrity hashes.',
            frameworks: ['NIST SSDF PW.4', 'SLSA L2', 'OWASP SCVS']
          });
        }
        if (copyleftDeps.length > 0) {
          add('SC-04', {
            title: `Copyleft transitive/direct packages detected in ${relPath}`,
            severity: 'Low',
            status: 'Validated',
            file: relPath,
            redacted_evidence: `Detected ${copyleftDeps.length} copyleft package(s): ${copyleftDeps.slice(0, 5).join(', ')}`,
            remediation: 'Review copyleft obligations or substitute permissive MIT/Apache-2.0 alternatives where required by org policy.',
            frameworks: ['OWASP SCVS L2', 'Enterprise License Compliance']
          });
        }
      } catch {
        // Ignore invalid JSON
      }
    }

    // SC-03: Bounded working-tree text scan, including tests and examples.
    if (!BINARY_EXTS.has(ext)) {
      let stat;
      try { stat = fs.statSync(file); } catch { continue; }
      if (stat.size > 2 * 1024 * 1024) { secretFilesSkipped++; continue; }
      secretFilesScanned++;

      const text = fs.readFileSync(file, 'utf8');
      const lines = text.split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (!line) continue;
        for (const rule of SECRET_RULES) {
          rule.re.lastIndex = 0;
          const m = rule.re.exec(line);
          if (m) {
            const matched = m[1] || m[0];
            const secretCore = m[2] || matched;
            // Only a matched placeholder credential is excluded; nearby text and filenames do not suppress detection.
            if (rule.name === 'Database URL with Inline Password' && PLACEHOLDER_RE.test(secretCore)) continue;
            if (rule.name === 'Database URL with Inline Password' && shannonEntropy(secretCore) < 2.5) continue;
            add('SC-03', {
              title: `${rule.name} detected in ${relPath}`,
              severity: rule.severity,
              status: 'Validated',
              file: relPath,
              line: i + 1,
              redacted_evidence: `Matched ${rule.name} at line ${i + 1} (secret value fully withheld).`,
              remediation: 'Immediately revoke/rotate the credential, purge from git history, and inject via external secret manager or runtime env.',
              frameworks: ['NIST SSDF PS.1', 'MITRE ATT&CK T1552.001', 'PCI-DSS Req 3.5']
            });
            break;
          }
        }
      }
    }

    // SC-06 (Governance): Time-boxed security exceptions expiry check (exceptions.json / security-exceptions.json)
    if (/^(?:security-)?exceptions\.json$/i.test(base)) {
      try {
        const exDoc = JSON.parse(fs.readFileSync(file, 'utf8'));
        const list = Array.isArray(exDoc) ? exDoc : (exDoc.exceptions || []);
        const nowMs = Date.now();
        for (const ex of list) {
          if (ex && ex.expiry_utc && Date.parse(ex.expiry_utc) < nowMs) {
            add('SC-05', {
              title: `Expired security risk exception (${ex.finding_id || 'unknown'}) in ${relPath}`,
              severity: 'High',
              status: 'Validated',
              file: relPath,
              redacted_evidence: `Exception for ${ex.finding_id || 'unknown'} (owner=${ex.owner || 'unset'}) expired at ${ex.expiry_utc}.`,
              remediation: 'Remediate the underlying finding or renew risk acceptance with documented compensating control and new expiry.',
              frameworks: ['NIST SSDF RV.1', 'OWASP SAMM Governance', 'SOC 2 CC3.2']
            });
          }
        }
      } catch {
        // Ignore invalid exception JSON
      }
    }
  }

  // SC-03: bounded local history review across available refs; not exhaustive.
  let gitHistoryScanned = false;
  let gitHistoryStatus = 'NOT_A_REPOSITORY';
  if (fs.existsSync(path.join(absTarget, '.git'))) {
    gitHistoryStatus = 'INCOMPLETE_OR_UNAVAILABLE';
    const logRes = spawnSanitized('git', ['-C', absTarget, 'log', '--all', '-n', '100', '-p', '--no-color', '--no-ext-diff', '--no-textconv'], {
      encoding: 'utf8',
      timeout: 5000,
      maxBuffer: 8 * 1024 * 1024
    });
    if (logRes.status === 0 && logRes.stdout) {
      gitHistoryScanned = true;
      gitHistoryStatus = 'BOUNDED_HISTORY_REVIEW';
      let currentCommit = 'HEAD';
      let currentFile = 'git-history';
      for (const line of logRes.stdout.split(/\r?\n/)) {
        if (line.startsWith('commit ')) { currentCommit = line.slice(7, 15); continue; }
        if (line.startsWith('+++ b/')) { currentFile = line.slice(6); continue; }
        if (!line.startsWith('+') || line.startsWith('+++')) continue;
        for (const rule of SECRET_RULES) {
          rule.re.lastIndex = 0;
          const m = rule.re.exec(line);
          if (m && !(rule.name === 'Database URL with Inline Password' && PLACEHOLDER_RE.test(m[2] || m[1] || m[0]))) {
            add('SC-03', {
              title: `${rule.name} found in recent Git history (${currentCommit})`,
              severity: 'Critical',
              status: 'Validated',
              file: currentFile,
              redacted_evidence: `Commit ${currentCommit} added ${rule.name} in ${currentFile} (secret value redacted).`,
              remediation: 'Revoke/rotate credential immediately and scrub commit history using git-filter-repo.',
              frameworks: ['NIST SSDF PS.1', 'MITRE ATT&CK T1552.001']
            });
            break;
          }
        }
      }
    }
  }

  // Build CycloneDX 1.5 SBOM object
  const sbom = {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      component: {
        type: 'application',
        name: path.basename(absTarget)
      }
    },
    components: [...sbomComponents.values()]
  };

  if (options.emitSbom) {
    fs.writeFileSync(path.resolve(options.emitSbom), JSON.stringify(sbom, null, 2) + '\n', 'utf8');
  }

  if (options.requireSbom && packageJsonsScanned > 0 && existingSbomFiles === 0 && !options.emitSbom) {
    add('SC-05', {
      title: `No CycloneDX/SPDX SBOM artifact found in ${path.basename(absTarget)}`,
      severity: 'Medium',
      status: 'Validated',
      file: '.',
      redacted_evidence: `packageJsons=${packageJsonsScanned}, lockfiles=${lockfilesScanned}, existing_sboms=0`,
      remediation: 'Generate CycloneDX 1.5 SBOM via audit-supply-chain.mjs --emit-sbom sbom.cdx.json or npm sbom in CI.',
      frameworks: ['NIST SSDF PS.3', 'SLSA L2', 'PCI-DSS Req 6.3.2']
    });
  }

  const schema = JSON.parse(fs.readFileSync(SCHEMA_PATH, 'utf8'));
  const schemaErrors = [];
  for (const f of findings) {
    const errs = validateFinding(f, schema);
    if (errs.length) schemaErrors.push({ id: f.id, errors: errs });
  }

  return {
    tool: 'audit-supply-chain.mjs',
    version: '1.0.0',
    mode: 'A0_OBSERVE_READONLY',
    target: absTarget,
    timestamp_utc: new Date().toISOString(),
    files_scanned: files.length,
    package_jsons: packageJsonsScanned,
    lockfiles_scanned: lockfilesScanned,
    git_history_scanned: gitHistoryScanned,
    secret_scan_coverage: { text_files_scanned: secretFilesScanned, oversized_text_files_skipped: secretFilesSkipped, history_status: gitHistoryStatus, history_commit_limit: 100, exhaustive: false },
    existing_sboms: existingSbomFiles,
    sbom_components_inventoried: sbom.components.length,
    findings_count: findings.length,
    schema_valid: schemaErrors.length === 0,
    schema_errors: schemaErrors,
    findings
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const args = process.argv.slice(2);
  let target = '.';
  let format = 'text';
  let emitSbom = null;
  let requireSbom = false;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--format' && args[i + 1]) format = args[++i];
    else if (args[i] === '--emit-sbom' && args[i + 1]) emitSbom = args[++i];
    else if (args[i] === '--require-sbom') requireSbom = true;
    else if (!args[i].startsWith('-')) target = args[i];
  }
  const report = auditSupplyChain(target, { emitSbom, requireSbom });
  if (!report.schema_valid) {
    console.error('FATAL: Supply-chain schema validation failed:', JSON.stringify(report.schema_errors));
    process.exit(2);
  }
  if (format === 'json') {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(`=== A0 SUPPLY-CHAIN & SBOM AUDIT (${report.timestamp_utc}) ===`);
    console.log(`Target: ${report.target} | Files: ${report.files_scanned} | Lockfiles: ${report.lockfiles_scanned} | Prod SBOM Components: ${report.sbom_components_inventoried} | Findings: ${report.findings_count} | SchemaValid: ${report.schema_valid}`);
    for (const f of report.findings) {
      console.log(`  [${f.control} ${f.severity}] ${f.title} -> ${f.redacted_evidence}`);
    }
    if (report.findings.length === 0) console.log('  No findings in bounded scan; not proof of absence.');
  }
}
