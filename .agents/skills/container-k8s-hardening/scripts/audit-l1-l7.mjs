#!/usr/bin/env node
/**
 * DevSecOps Container, Kubernetes, CI/CD, Supply-Chain & AI Sandbox Auditor (Layers L1-L7 + AI)
 * Read-only (A0 Observe). Emits findings validated strictly against assets/finding.schema.json.
 * Zero external dependencies.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const SKILL_ROOT = path.resolve(__dirname, '..');
const SCHEMA_PATH = path.join(SKILL_ROOT, 'assets', 'finding.schema.json');

const SECRET_PATTERNS = [
  /((?:PASSWORD|PASSWD|SECRET|API_KEY|TOKEN|PRIVATE_KEY|AWS_SECRET_ACCESS_KEY)\s*[=:]\s*)([^\s"'`]+)/gi,
  /(AKIA[0-9A-Z]{16})/g,
  /(gh[pousr]_[A-Za-z0-9_]{16,})/g,
  /(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*)/g
];

export function redactSecrets(text) {
  let out = String(text || '');
  out = out.replace(SECRET_PATTERNS[0], '$1[REDACTED]');
  out = out.replace(SECRET_PATTERNS[1], '[REDACTED_AWS_KEY]');
  out = out.replace(SECRET_PATTERNS[2], '[REDACTED_GH_TOKEN]');
  out = out.replace(SECRET_PATTERNS[3], '[REDACTED_JWT]');
  return out;
}

export function validateAgainstFindingSchema(finding, schema) {
  const errors = [];
  if (!finding || typeof finding !== 'object' || Array.isArray(finding)) {
    return ['Finding must be an object'];
  }
  for (const req of schema.required || []) {
    if (!(req in finding) || finding[req] === undefined || finding[req] === null) {
      errors.push(`Missing required field: ${req}`);
    }
  }
  const props = schema.properties || {};
  for (const [key, def] of Object.entries(props)) {
    if (!(key in finding) || finding[key] === undefined) continue;
    const val = finding[key];
    if (def.type === 'string') {
      if (typeof val !== 'string') errors.push(`${key} must be string`);
      else {
        if (def.minLength && val.length < def.minLength) errors.push(`${key} shorter than ${def.minLength}`);
        if (def.pattern && !(new RegExp(def.pattern).test(val))) errors.push(`${key} fails pattern ${def.pattern}: ${val}`);
        if (def.enum && !def.enum.includes(val)) errors.push(`${key} not in enum: ${val}`);
      }
    } else if (def.type === 'integer') {
      if (!Number.isInteger(val)) errors.push(`${key} must be integer`);
      if (def.minimum !== undefined && val < def.minimum) errors.push(`${key} < ${def.minimum}`);
    } else if (def.type === 'array') {
      if (!Array.isArray(val)) errors.push(`${key} must be array`);
      else {
        if (def.minItems && val.length < def.minItems) errors.push(`${key} has fewer than ${def.minItems} items`);
        if (def.items?.type === 'string') {
          for (const item of val) {
            if (typeof item !== 'string') errors.push(`${key} item must be string`);
          }
        }
      }
    } else if (def.type === 'object') {
      const subErrors = validateAgainstFindingSchema(val, def);
      for (const se of subErrors) errors.push(`${key}.${se}`);
    }
  }
  return errors;
}

const SKIP_DIRS = new Set(['.git', 'node_modules', 'dist', 'build', '.next', 'coverage', '__pycache__', '.venv', 'venv']);

function walkFiles(dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  const stat = fs.statSync(dir);
  if (stat.isFile()) {
    out.push(dir);
    return out;
  }
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (SKIP_DIRS.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walkFiles(full, out);
    else if (entry.isFile()) out.push(full);
  }
  return out;
}

function makeFinding({
  control,
  layer,
  seq,
  title,
  severity,
  status = 'Hypothesis',
  frameworks,
  command,
  evidenceText,
  file,
  line,
  impact,
  preconditions,
  compensating_controls = 'None verified in static audit.',
  fix_summary,
  verification,
  rollback = 'Revert commit or restore previous manifest/workflow revision.',
  owner = 'Platform / DevSecOps',
  sla_days
}) {
  const defaultSla = severity === 'Critical' ? 7 : severity === 'High' ? 30 : severity === 'Medium' ? 90 : 180;
  const evidence = {
    command,
    redacted_output: 'Control matched; inspect the reported location locally (source withheld).',
    timestamp_utc: new Date().toISOString()
  };
  if (file) evidence.file = file;
  if (Number.isInteger(line) && line >= 1) evidence.line = line;

  return {
    id: `${control}-${String(seq).padStart(2, '0')}`,
    title,
    control,
    layer,
    severity,
    status,
    frameworks,
    evidence,
    impact,
    preconditions,
    compensating_controls,
    fix_summary,
    verification,
    rollback,
    owner_sla: {
      owner,
      sla_days: sla_days ?? defaultSla
    }
  };
}

function ipv4ToInt(ip) {
  const parts = String(ip).trim().split('.').map(Number);
  if (parts.length !== 4 || parts.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return (((parts[0] << 24) >>> 0) + ((parts[1] << 16) >>> 0) + ((parts[2] << 8) >>> 0) + (parts[3] >>> 0)) >>> 0;
}

export function cidrContainsIp(cidr, targetIp) {
  const m = String(cidr).trim().match(/^(\d+\.\d+\.\d+\.\d+)\/(\d{1,2})$/);
  if (!m) return false;
  const base = ipv4ToInt(m[1]);
  const target = ipv4ToInt(targetIp);
  const prefix = Number(m[2]);
  if (base === null || target === null || prefix < 0 || prefix > 32) return false;
  const mask = prefix === 0 ? 0 : ((0xFFFFFFFF << (32 - prefix)) >>> 0);
  return ((base & mask) >>> 0) === ((target & mask) >>> 0);
}

function docBlocksImdsViaExcept(doc) {
  const cidrs = [...doc.matchAll(/\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\/\d{1,2})\b/g)].map(m => m[1]);
  // Look specifically for CIDRs inside except: blocks covering 169.254.169.254
  const exceptBlocks = [...doc.matchAll(/except:\s*([\s\S]*?)(?=\n\s*(?:ports:|-\s*to:|-\s*ipBlock:|ingress:|egress:)|$)/gi)];
  for (const eb of exceptBlocks) {
    const exCidrs = [...eb[1].matchAll(/(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\/\d{1,2})/g)].map(m => m[1]);
    if (exCidrs.some(c => cidrContainsIp(c, '169.254.169.254'))) return true;
  }
  return cidrs.some(c => c !== '0.0.0.0/0' && cidrContainsIp(c, '169.254.169.254') && /except:/i.test(doc));
}

function splitYamlDocs(content) {
  return content
    .split(/^---\s*$/m)
    .map(doc => doc.trim())
    .filter(doc => doc.length > 0 && !doc.split('\n').every(l => !l.trim() || l.trim().startsWith('#')));
}

function extractYamlKind(doc) {
  const m = doc.match(/^kind:\s*['"]?([A-Za-z0-9_.-]+)['"]?/m);
  return m ? m[1] : null;
}

function extractYamlName(doc) {
  const m = doc.match(/metadata:\s*[\r\n]+[\s\S]{0,200}?name:\s*['"]?([A-Za-z0-9_.-]+)['"]?/);
  return m ? m[1] : 'unnamed';
}

export function auditDirectory(targetPath, options = {}) {
  const layerFilter = options.layer ? String(options.layer).toUpperCase() : null;
  const requireAdmission = Boolean(options.requireAdmission);
  const absTarget = path.resolve(targetPath);
  const files = walkFiles(absTarget);
  const findings = [];
  const counters = {};
  const nextSeq = (ctrl) => {
    counters[ctrl] = (counters[ctrl] || 0) + 1;
    return counters[ctrl];
  };
  const allowLayer = (layer) => !layerFilter || layerFilter === layer;
  const rel = (f) => path.relative(absTarget, f).replace(/\\/g, '/') || path.basename(f);
  const cmdStr = `node scripts/audit-l1-l7.mjs "${absTarget}"${layerFilter ? ` --layer ${layerFilter}` : ''}`;

  const k8sDocs = [];
  let hasWorkloadManifest = false;
  let hasDefaultDenyNetPol = false;
  let hasAnyNetPol = false;
  let hasModernAdmissionPolicy = false;

  for (const file of files) {
    const base = path.basename(file);
    const relPath = rel(file);
    const lowerRel = relPath.toLowerCase();
    const ext = path.extname(file).toLowerCase();

    // ---------------- L1: Dockerfiles ----------------
    if (allowLayer('L1') && (/^dockerfile(\..+)?$/i.test(base) || /\.dockerfile$/i.test(base))) {
      const content = fs.readFileSync(file, 'utf8');
      const lines = content.split(/\r?\n/);

      // Check non-root USER
      const userMatches = lines.filter(l => /^\s*USER\s+/i.test(l));
      const lastUser = userMatches.length ? userMatches[userMatches.length - 1].trim() : '';
      if (!lastUser || /^USER\s+(root|0)(:(root|0))?(\s|$)/i.test(lastUser)) {
        findings.push(makeFinding({
          control: 'K8S-L1-01',
          layer: 'L1',
          seq: nextSeq('K8S-L1-01'),
          title: `Container image runs as root in ${relPath}`,
          severity: 'High',
          status: 'Validated',
          frameworks: ['CIS Docker 4.1', 'NIST 800-190 4.1.1', 'MITRE ATT&CK T1611'],
          command: cmdStr,
          evidenceText: lastUser ? `Final USER directive: ${lastUser}` : 'No non-root USER directive present in Dockerfile.',
          file: relPath,
          impact: 'Compromised application process executes with UID 0 inside container, easing escape and host file tampering.',
          preconditions: 'Code execution inside running container.',
          fix_summary: 'Add non-root USER (e.g., USER 65532:65532 or USER node) in final build stage.',
          verification: 'Inspect image config via docker inspect --format "{{.Config.User}}" and re-run audit-l1-l7.mjs.'
        }));
      }

      if (!/^\s*HEALTHCHECK\b/im.test(content)) {
        findings.push(makeFinding({
          control: 'K8S-L1-01',
          layer: 'L1',
          seq: nextSeq('K8S-L1-01'),
          title: `Missing HEALTHCHECK instruction in ${relPath}`,
          severity: 'Low',
          status: 'Validated',
          frameworks: ['CIS Docker 4.6', 'NIST 800-190 4.1.1'],
          command: cmdStr,
          evidenceText: 'Dockerfile does not define a HEALTHCHECK instruction.',
          file: relPath,
          impact: 'Container orchestrators or local runtimes cannot detect wedged/unhealthy container processes.',
          preconditions: 'Runtime relies on container image health probe.',
          fix_summary: 'Add a lightweight HEALTHCHECK CMD probing the local health endpoint.',
          verification: 'Re-run audit-l1-l7.mjs --layer L1 and confirm HEALTHCHECK is present.'
        }));
      }

      // Check FROM digest pinning & :latest & build secrets
      const stageAliases = new Set();
      lines.forEach((line, idx) => {
        const fromMatch = line.match(/^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?/i);
        if (fromMatch) {
          const img = fromMatch[1];
          const alias = fromMatch[2];
          if (alias) stageAliases.add(alias.toLowerCase());
          const isStageRef = stageAliases.has(img.toLowerCase()) || img.toLowerCase() === 'scratch';
          if (!isStageRef && (/:latest$/i.test(img) || !/@sha256:[0-9a-f]{64}/i.test(img))) {
            findings.push(makeFinding({
              control: 'K8S-L1-02',
              layer: 'L1',
              seq: nextSeq('K8S-L1-02'),
              title: `Unpinned base image in ${relPath}`,
              severity: 'High',
              status: 'Validated',
              frameworks: ['CIS Docker 4.2', 'NIST 800-190 4.1.2', 'MITRE ATT&CK T1525'],
              command: cmdStr,
              evidenceText: `Line ${idx + 1}: ${line.trim()}`,
              file: relPath,
              line: idx + 1,
              impact: 'Mutable base image tags allow upstream image substitution or drift across builds.',
              preconditions: 'Upstream registry compromise or tag overwrite.',
              fix_summary: 'Pin FROM image with immutable @sha256:<64-hex> digest.',
              verification: 'Verify FROM uses @sha256 digest and re-run audit-l1-l7.mjs --layer L1.'
            }));
          }
        }
        if (/^\s*(ENV|ARG)\s+.*?(PASSWORD|PASSWD|SECRET|API_KEY|TOKEN|PRIVATE_KEY)\s*[= ]+\S+/i.test(line)) {
          findings.push(makeFinding({
            control: 'K8S-L1-02',
            layer: 'L1',
            seq: nextSeq('K8S-L1-02'),
            title: `Hardcoded build-time secret in ${relPath}`,
            severity: 'Critical',
            status: 'Validated',
            frameworks: ['CIS Docker 4.10', 'MITRE ATT&CK T1552.001'],
            command: cmdStr,
            evidenceText: `Line ${idx + 1}: ${line.trim()}`,
            file: relPath,
            line: idx + 1,
            impact: 'Credentials baked into image layers or build history are readable via docker history/inspect.',
            preconditions: 'Read access to container image or registry.',
            fix_summary: 'Remove secret from ENV/ARG and mount ephemerally with BuildKit --mount=type=secret.',
            verification: 'Inspect docker history --no-trunc and re-run audit-l1-l7.mjs --layer L1.'
          }));
        }
      });
    }

    // ---------------- L2: GitHub Actions CI/CD ----------------
    if (allowLayer('L2') && lowerRel.includes('.github/workflows/') && (ext === '.yml' || ext === '.yaml')) {
      const content = fs.readFileSync(file, 'utf8');
      const lines = content.split(/\r?\n/);

      lines.forEach((line, idx) => {
        const usesMatch = line.match(/^\s*-?\s*uses:\s*['"]?([^'"#\s]+)['"]?/);
        if (usesMatch) {
          const ref = usesMatch[1];
          if (!ref.startsWith('./') && !ref.startsWith('docker://') && !/@[0-9a-f]{40}$/i.test(ref)) {
            findings.push(makeFinding({
              control: 'K8S-L2-01',
              layer: 'L2',
              seq: nextSeq('K8S-L2-01'),
              title: `Unpinned GitHub Action tag in ${relPath}`,
              severity: 'Critical',
              status: 'Validated',
              frameworks: ['SLSA L2-L3', 'NIST 800-190 4.2.3', 'MITRE ATT&CK T1195.002', 'OWASP CICD-SEC-8'],
              command: cmdStr,
              evidenceText: `Line ${idx + 1}: ${line.trim()}`,
              file: relPath,
              line: idx + 1,
              impact: 'Compromised upstream action tag repointing executes arbitrary code inside CI runners with access to secrets.',
              preconditions: 'Upstream action repository or tag compromise.',
              fix_summary: 'Pin every external action to its full 40-character commit SHA.',
              verification: 'Verify all uses: entries match @[0-9a-f]{40} and re-run audit-l1-l7.mjs --layer L2.'
            }));
          }
        }
        if (/\$\{\{\s*github\.event\.(issue|pull_request|comment|discussion|head_commit)\.(title|body|head\.ref|message)/i.test(line)) {
          findings.push(makeFinding({
            control: 'K8S-L2-02',
            layer: 'L2',
            seq: nextSeq('K8S-L2-02'),
            title: `Potential GitHub Actions script injection in ${relPath}`,
            severity: 'Critical',
            status: 'Validated',
            frameworks: ['OWASP CICD-SEC-4', 'MITRE ATT&CK T1195.002'],
            command: cmdStr,
            evidenceText: `Line ${idx + 1}: ${line.trim()}`,
            file: relPath,
            line: idx + 1,
            impact: 'Untrusted PR/issue text interpolated directly into shell command enables arbitrary runner code execution.',
            preconditions: 'External PR or issue creation.',
            fix_summary: 'Pass untrusted github.event.* expressions through job/step env: variables instead of inline run: interpolation.',
            verification: 'Re-run audit-l1-l7.mjs --layer L2 and confirm zero direct expression interpolations.'
          }));
        }
      });

      if (!/^permissions:/m.test(content) || /^permissions:\s*write-all/m.test(content)) {
        findings.push(makeFinding({
          control: 'K8S-L2-01',
          layer: 'L2',
          seq: nextSeq('K8S-L2-01'),
          title: `Missing least-privilege top-level permissions in ${relPath}`,
          severity: 'High',
          status: 'Validated',
          frameworks: ['OWASP CICD-SEC-1', 'SLSA L2', 'MITRE ATT&CK T1195.002'],
          command: cmdStr,
          evidenceText: 'Workflow lacks explicit top-level permissions: contents: read or sets write-all.',
          file: relPath,
          impact: 'Compromised CI step inherits overly broad GITHUB_TOKEN write privileges.',
          preconditions: 'Code execution in workflow step.',
          fix_summary: 'Add top-level permissions: contents: read and grant narrower write scopes only per job.',
          verification: 'Re-run audit-l1-l7.mjs --layer L2.'
        }));
      }

      if (/pull_request_target/i.test(content) && /github\.event\.pull_request\.head\.(sha|ref)/i.test(content)) {
        findings.push(makeFinding({
          control: 'K8S-L2-02',
          layer: 'L2',
          seq: nextSeq('K8S-L2-02'),
          title: `Unsafe pull_request_target checkout of untrusted PR head in ${relPath}`,
          severity: 'Critical',
          status: 'Validated',
          frameworks: ['OWASP CICD-SEC-4', 'MITRE ATT&CK T1195.002'],
          command: cmdStr,
          evidenceText: 'Workflow uses pull_request_target alongside checkout of github.event.pull_request.head.',
          file: relPath,
          impact: 'Fork PR executes untrusted code with base repository secrets and write GITHUB_TOKEN.',
          preconditions: 'Attacker opens a pull request from a fork.',
          fix_summary: 'Switch trigger to pull_request or separate privileged actions into workflow_run without checking out untrusted code.',
          verification: 'Re-run audit-l1-l7.mjs --layer L2.'
        }));
      }

      if (/AWS_SECRET_ACCESS_KEY|GCP_SA_KEY/i.test(content) && !/id-token:\s*write/i.test(content)) {
        findings.push(makeFinding({
          control: 'K8S-L2-02',
          layer: 'L2',
          seq: nextSeq('K8S-L2-02'),
          title: `Static cloud credentials used instead of OIDC in ${relPath}`,
          severity: 'High',
          status: 'Hypothesis',
          frameworks: ['OWASP CICD-SEC-6', 'MITRE ATT&CK T1552'],
          command: cmdStr,
          evidenceText: 'Workflow references static cloud key secrets without OIDC id-token: write federation.',
          file: relPath,
          impact: 'Long-lived cloud keys exfiltrated from CI remain valid outside workflow execution.',
          preconditions: 'Runner compromise or secret leakage.',
          fix_summary: 'Migrate to OIDC workload identity federation (permissions: id-token: write) with short-lived assumed roles.',
          verification: 'Verify static cloud keys removed and OIDC role assumption succeeds.'
        }));
      }

      if (/npm\s+ci\s*\|\|\s*npm\s+install/i.test(content)) {
        findings.push(makeFinding({
          control: 'K8S-L2-02',
          layer: 'L2',
          seq: nextSeq('K8S-L2-02'),
          title: `Non-deterministic "npm ci || npm install" fallback in ${relPath}`,
          severity: 'Medium',
          status: 'Validated',
          frameworks: ['SLSA L2', 'NIST SSDF PW.4', 'MITRE ATT&CK T1195.001'],
          command: cmdStr,
          evidenceText: 'Workflow falls back from npm ci to mutable npm install on lockfile mismatch.',
          file: relPath,
          impact: 'Allows silently resolving unpinned or drifting transitive dependencies in CI instead of failing on lockfile tampering.',
          preconditions: 'Lockfile drift or tampered package.json in PR.',
          fix_summary: 'Use strict "npm ci --ignore-scripts" without fallback to npm install.',
          verification: 'Re-run audit-l1-l7.mjs --layer L2.'
        }));
      }

      if (allowLayer('L3') && /(docker\s+push|docker\/build-push-action)/i.test(content) && !/(cosign|attest-build-provenance)/i.test(content)) {
        findings.push(makeFinding({
          control: 'K8S-L3-02',
          layer: 'L3',
          seq: nextSeq('K8S-L3-02'),
          title: `Image push workflow missing Cosign signing or SLSA provenance in ${relPath}`,
          severity: 'High',
          status: 'Validated',
          frameworks: ['CIS K8s 5.5.1', 'SLSA L3', 'NIST 800-190 4.2.2'],
          command: cmdStr,
          evidenceText: 'Workflow pushes container images without invoking cosign or actions/attest-build-provenance.',
          file: relPath,
          impact: 'Downstream Kubernetes admission controllers cannot cryptographically verify image origin or build integrity.',
          preconditions: 'Registry compromise or unauthorized image push.',
          fix_summary: 'Add keyless cosign sign and actions/attest-build-provenance (pinned by 40-char SHA).',
          verification: 'Run cosign verify on pushed digest and re-run audit-l1-l7.mjs --layer L3.'
        }));
      }
    }

    // ---------------- L3: Lockfile Integrity ----------------
    if (allowLayer('L3') && base === 'package-lock.json') {
      try {
        const lock = JSON.parse(fs.readFileSync(file, 'utf8'));
        const pkgs = lock.packages || {};
        let badResolved = null;
        let missingIntegrity = null;
        for (const [pkgPath, meta] of Object.entries(pkgs)) {
          if (!pkgPath || !meta || meta.link) continue;
          if (meta.resolved && !String(meta.resolved).startsWith('https://')) {
            badResolved = `${pkgPath} -> ${meta.resolved}`;
            break;
          }
          if (meta.resolved && (!meta.integrity || !/^sha(256|384|512)-/i.test(meta.integrity))) {
            missingIntegrity = pkgPath;
            break;
          }
        }
        if (badResolved || missingIntegrity) {
          findings.push(makeFinding({
            control: 'K8S-L3-01',
            layer: 'L3',
            seq: nextSeq('K8S-L3-01'),
            title: `Lockfile integrity/HTTPS violation in ${relPath}`,
            severity: 'High',
            status: 'Validated',
            frameworks: ['NIST 800-190 4.2.2', 'SLSA L2', 'MITRE ATT&CK T1195.001'],
            command: cmdStr,
            evidenceText: badResolved ? `Non-HTTPS tarball URL: ${badResolved}` : `Missing SRI sha256/sha512 integrity hash on ${missingIntegrity}`,
            file: relPath,
            impact: 'Tampered or MITM-injected dependency tarballs could install malicious code during CI builds.',
            preconditions: 'Registry MITM or lockfile poisoning.',
            fix_summary: 'Regenerate package-lock.json over HTTPS with full sha512 SRI hashes and run npm ci --ignore-scripts.',
            verification: 'Re-run audit-l1-l7.mjs --layer L3 and npm sbom --sbom-format=cyclonedx.'
          }));
        }
      } catch {
        // Ignore non-JSON lockfile parse issues
      }
    }

    // ---------------- Collect YAML for L4 / L5 / L6 / L7 / AI ----------------
    if ((ext === '.yml' || ext === '.yaml') && !lowerRel.includes('.github/workflows/')) {
      const content = fs.readFileSync(file, 'utf8');
      for (const doc of splitYamlDocs(content)) {
        const kind = extractYamlKind(doc);
        if (kind) {
          k8sDocs.push({ file: relPath, kind, name: extractYamlName(doc), doc });
        }
      }
    }

    // ---------------- AI: Unsafe Python Model Deserialization ----------------
    if (allowLayer('AI') && ext === '.py') {
      const content = fs.readFileSync(file, 'utf8');
      const lines = content.split(/\r?\n/);
      lines.forEach((line, idx) => {
        const isPickle = /\bpickle\.loads?\s*\(/.test(line);
        const isUnsafeTorch = /\btorch\.load\s*\(/.test(line) && !/weights_only\s*=\s*True/.test(line);
        if (isPickle || isUnsafeTorch) {
          findings.push(makeFinding({
            control: 'K8S-AI-01',
            layer: 'AI',
            seq: nextSeq('K8S-AI-01'),
            title: `Unsafe model deserialization in ${relPath}`,
            severity: 'Critical',
            status: 'Validated',
            frameworks: ['OWASP LLM07', 'MITRE ATLAS AML.T0048', 'MITRE ATT&CK T1059'],
            command: cmdStr,
            evidenceText: `Line ${idx + 1}: ${line.trim()}`,
            file: relPath,
            line: idx + 1,
            impact: 'Loading poisoned pickle or legacy PyTorch checkpoints executes arbitrary Python code on inference/agent pods.',
            preconditions: 'Untrusted or tampered model weight file.',
            fix_summary: 'Use safetensors format or pass weights_only=True to torch.load and verify artifact SHA-256 digest.',
            verification: 'Re-run audit-l1-l7.mjs --layer AI and confirm zero unsafe pickle/torch.load calls.'
          }));
        }
      });
    }
  }

  // ---------------- Analyze Collected K8s YAML Documents ----------------
  const workloadKinds = new Set(['Pod', 'Deployment', 'DaemonSet', 'StatefulSet', 'Job', 'CronJob']);

  for (const item of k8sDocs) {
    const { file, kind, name, doc } = item;

    if (workloadKinds.has(kind)) hasWorkloadManifest = true;

    // L3: Image Digest Pinning inside K8s Workloads
    if (allowLayer('L3') && workloadKinds.has(kind)) {
      const imgMatches = [...doc.matchAll(/^\s*-?\s*image:\s*['"]?([^\s'"#]+)['"]?/gm)];
      for (const m of imgMatches) {
        const img = m[1];
        if (!/@sha256:[0-9a-f]{64}/i.test(img) || /:latest$/i.test(img)) {
          findings.push(makeFinding({
            control: 'K8S-L3-02',
            layer: 'L3',
            seq: nextSeq('K8S-L3-02'),
            title: `Unpinned container image in ${kind}/${name} (${file})`,
            severity: 'High',
            status: 'Validated',
            frameworks: ['CIS K8s 5.5.1', 'NIST 800-190 4.1.2', 'MITRE ATT&CK T1525'],
            command: cmdStr,
            evidenceText: `${kind}/${name} references mutable image: ${img}`,
            file,
            impact: 'Mutable image tags can resolve to tampered or unexpected digests at pod scheduling time.',
            preconditions: 'Registry tag overwrite or compromised CI push.',
            fix_summary: 'Pin container image by immutable @sha256:<64-hex> digest and enforce via admission policy.',
            verification: 'Re-run audit-l1-l7.mjs --layer L3 and verify ValidatingAdmissionPolicy allows the manifest.'
          }));
        }
      }
    }

    // L4: Namespace PSA & Workload SecurityContext
    if (allowLayer('L4')) {
      if (kind === 'Namespace' && !['kube-system', 'kube-public', 'kube-node-lease'].includes(name)) {
        if (!/pod-security\.kubernetes\.io\/enforce:\s*['"]?restricted['"]?/.test(doc)) {
          findings.push(makeFinding({
            control: 'K8S-L4-01',
            layer: 'L4',
            seq: nextSeq('K8S-L4-01'),
            title: `Namespace/${name} missing Pod Security Admission restricted label (${file})`,
            severity: 'High',
            status: 'Validated',
            frameworks: ['CIS K8s 5.2.1', 'NIST 800-190 4.4.1', 'MITRE ATT&CK T1611'],
            command: cmdStr,
            evidenceText: `Namespace/${name} lacks label pod-security.kubernetes.io/enforce: restricted.`,
            file,
            impact: 'Privileged or root pods can be admitted into the namespace without control-plane rejection.',
            preconditions: 'Ability to create pods/deployments in namespace.',
            fix_summary: 'Add pod-security.kubernetes.io/enforce: restricted (after testing with warn/audit and --dry-run=server).',
            verification: 'Run kubectl label --dry-run=server ns/<ns> pod-security.kubernetes.io/enforce=restricted.'
          }));
        }
      }

      if (workloadKinds.has(kind)) {
        // L4-02: Privileged, host namespaces, hostPath
        const bannedPatterns = [
          { re: /privileged:\s*true/i, label: 'privileged: true' },
          { re: /hostPID:\s*true/i, label: 'hostPID: true' },
          { re: /hostIPC:\s*true/i, label: 'hostIPC: true' },
          { re: /hostNetwork:\s*true/i, label: 'hostNetwork: true' },
          { re: /hostPath:/i, label: 'hostPath volume mount' }
        ];
        const hits = bannedPatterns.filter(p => p.re.test(doc)).map(p => p.label);
        if (hits.length > 0) {
          findings.push(makeFinding({
            control: 'K8S-L4-02',
            layer: 'L4',
            seq: nextSeq('K8S-L4-02'),
            title: `Dangerous host/privileged runtime flags in ${kind}/${name} (${file})`,
            severity: 'Critical',
            status: 'Validated',
            frameworks: ['CIS K8s 5.2.1-5.2.5', 'NIST 800-190 4.3.4', 'MITRE ATT&CK T1611'],
            command: cmdStr,
            evidenceText: `${kind}/${name} uses prohibited settings: ${hits.join(', ')}`,
            file,
            impact: 'Compromised container can break namespace isolation and take over the host Kubernetes node.',
            preconditions: 'Code execution inside the container.',
            fix_summary: 'Remove privileged, hostPID, hostIPC, hostNetwork, and hostPath volumes.',
            verification: 'Re-run audit-l1-l7.mjs --layer L4 and confirm PSA restricted admission passes.'
          }));
        }

        // L4-01: Hardened securityContext checks
        const missingHardening = [];
        if (!/runAsNonRoot:\s*true/i.test(doc)) missingHardening.push('runAsNonRoot: true');
        if (!/allowPrivilegeEscalation:\s*false/i.test(doc)) missingHardening.push('allowPrivilegeEscalation: false');
        if (!/readOnlyRootFilesystem:\s*true/i.test(doc)) missingHardening.push('readOnlyRootFilesystem: true');
        if (!/drop:\s*(\[\s*['"]?ALL['"]?\s*\]|[\r\n]+\s*-\s*['"]?ALL['"]?)/i.test(doc)) missingHardening.push('capabilities.drop: [ALL]');
        if (!/seccompProfile:[\s\S]{0,80}?type:\s*(RuntimeDefault|Localhost)/i.test(doc)) missingHardening.push('seccompProfile.type: RuntimeDefault');

        if (missingHardening.length > 0) {
          findings.push(makeFinding({
            control: 'K8S-L4-01',
            layer: 'L4',
            seq: nextSeq('K8S-L4-01'),
            title: `Incomplete PSA restricted securityContext in ${kind}/${name} (${file})`,
            severity: 'High',
            status: 'Validated',
            frameworks: ['CIS K8s 5.2.6-5.2.9', 'NIST 800-190 4.3.2', 'MITRE ATT&CK T1068'],
            command: cmdStr,
            evidenceText: `${kind}/${name} missing required securityContext controls: ${missingHardening.join(', ')}`,
            file,
            impact: 'Excessive Linux capabilities, writable rootfs, or root UID expand post-exploitation blast radius.',
            preconditions: 'Application vulnerability inside container.',
            fix_summary: 'Add runAsNonRoot: true, allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities.drop: [ALL], seccompProfile: RuntimeDefault.',
            verification: 'Re-run audit-l1-l7.mjs --layer L4.'
          }));
        }
      }
    }

    // L5: Control Plane, Kubelet & etcd Encryption
    if (allowLayer('L5')) {
      if (kind === 'KubeletConfiguration' || /kube-apiserver|kubelet/i.test(doc)) {
        const l5Issues = [];
        if (/--anonymous-auth=true/i.test(doc) || /anonymous:\s*[\r\n]+\s*enabled:\s*true/i.test(doc)) {
          l5Issues.push('anonymous authentication enabled');
        }
        if (/--read-only-port=(?!0\b)\d+/i.test(doc) || /readOnlyPort:\s*(?!0\b)\d+/i.test(doc)) {
          l5Issues.push('kubelet read-only port non-zero');
        }
        if (/kube-apiserver/i.test(doc) && !/--audit-log-path=/i.test(doc)) {
          l5Issues.push('kube-apiserver missing --audit-log-path');
        }
        if (l5Issues.length > 0) {
          findings.push(makeFinding({
            control: 'K8S-L5-01',
            layer: 'L5',
            seq: nextSeq('K8S-L5-01'),
            title: `Control-plane / kubelet hardening flaw in ${kind}/${name} (${file})`,
            severity: 'Critical',
            status: 'Validated',
            frameworks: ['CIS K8s 1.2.1,1.2.22,4.2.1,4.2.4', 'NIST 800-190 4.4.1', 'MITRE ATT&CK T1078'],
            command: cmdStr,
            evidenceText: `${kind}/${name} violations: ${l5Issues.join('; ')}`,
            file,
            impact: 'Unauthenticated API/kubelet access or blind control-plane telemetry allows undetected cluster compromise.',
            preconditions: 'Network access to API server or kubelet ports.',
            fix_summary: 'Disable anonymous auth, set kubelet readOnlyPort: 0, and enable kube-apiserver audit logging shipped off-cluster.',
            verification: 'Re-run audit-l1-l7.mjs --layer L5 and inspect control-plane pod specs.'
          }));
        }
      }

      if (kind === 'EncryptionConfiguration') {
        const kmsIdx = doc.search(/\bkms:/);
        const identityIdx = doc.search(/\bidentity:\s*\{\s*\}/);
        const hasV2 = /kms:[\s\S]{0,160}?apiVersion:\s*['"]?v2['"]?/.test(doc);
        if (!hasV2 || (identityIdx !== -1 && (kmsIdx === -1 || identityIdx < kmsIdx))) {
          findings.push(makeFinding({
            control: 'K8S-L5-02',
            layer: 'L5',
            seq: nextSeq('K8S-L5-02'),
            title: `Insecure etcd EncryptionConfiguration in ${file}`,
            severity: 'High',
            status: 'Validated',
            frameworks: ['CIS K8s 1.2.29,1.2.30', 'NIST 800-190 4.4.2', 'MITRE ATT&CK T1552'],
            command: cmdStr,
            evidenceText: !hasV2 ? 'EncryptionConfiguration does not configure KMS v2 provider.' : 'identity: {} appears before kms provider (secrets written unencrypted).',
            file,
            impact: 'Kubernetes Secrets in etcd snapshots or disk backups are exposed in plaintext.',
            preconditions: 'Read access to etcd snapshot or control-plane disk.',
            fix_summary: 'Configure kms with apiVersion: v2 as the FIRST provider in EncryptionConfiguration.',
            verification: 'Re-run audit-l1-l7.mjs --layer L5 and verify new secrets carry k8s:enc:kms:v2 prefix in etcd.'
          }));
        }
      }

      if (/etcd/i.test(name) && /--client-cert-auth=false/i.test(doc)) {
        findings.push(makeFinding({
          control: 'K8S-L5-02',
          layer: 'L5',
          seq: nextSeq('K8S-L5-02'),
          title: `etcd client certificate authentication disabled in ${file}`,
          severity: 'Critical',
          status: 'Validated',
          frameworks: ['CIS K8s 2.2', 'NIST 800-190 4.4.2', 'MITRE ATT&CK T1552'],
          command: cmdStr,
          evidenceText: 'etcd manifest sets --client-cert-auth=false.',
          file,
          impact: 'Any network peer reaching etcd port 2379 can read/modify all cluster state and secrets.',
          preconditions: 'Network reachability to etcd endpoint.',
          fix_summary: 'Enforce --client-cert-auth=true and mutual TLS on etcd.',
          verification: 'Re-run audit-l1-l7.mjs --layer L5.'
        }));
      }
    }

    // L6: NetworkPolicy, RBAC & Secrets
    if (allowLayer('L6')) {
      if (kind === 'NetworkPolicy') {
        hasAnyNetPol = true;
        const isDefaultDeny =
          /podSelector:\s*\{\s*\}/.test(doc) &&
          /Ingress/.test(doc) &&
          /Egress/.test(doc) &&
          (!/^\s*ingress:/m.test(doc) || /^\s*ingress:\s*\[\s*\]/m.test(doc)) &&
          (!/^\s*egress:/m.test(doc) || /^\s*egress:\s*\[\s*\]/m.test(doc));
        if (isDefaultDeny) hasDefaultDenyNetPol = true;

        if (/cidr:\s*['"]?0\.0\.0\.0\/0['"]?/.test(doc) && !docBlocksImdsViaExcept(doc)) {
          findings.push(makeFinding({
            control: 'K8S-L6-01',
            layer: 'L6',
            seq: nextSeq('K8S-L6-01'),
            title: `NetworkPolicy/${name} allows 0.0.0.0/0 egress without blocking IMDS 169.254.169.254/32 (${file})`,
            severity: 'High',
            status: 'Validated',
            frameworks: ['CIS K8s 5.3.2', 'NIST 800-190 4.3.5', 'MITRE ATT&CK T1552.005'],
            command: cmdStr,
            evidenceText: `NetworkPolicy/${name} specifies 0.0.0.0/0 without an except CIDR covering 169.254.169.254 (e.g. 169.254.169.254/32 or 169.254.0.0/16).`,
            file,
            impact: 'Pod SSRF or RCE can query Cloud Instance Metadata API to steal node IAM credentials.',
            preconditions: 'SSRF or shell inside pod on cloud-hosted Kubernetes node.',
            fix_summary: 'Add 169.254.169.254/32 or 169.254.0.0/16 (and internal RFC1918 CIDRs where unneeded) to ipBlock.except.',
            verification: 'Re-run audit-l1-l7.mjs --layer L6 and run benign wget probe to 169.254.169.254.'
          }));
        }
      }

      if (kind === 'Role' || kind === 'ClusterRole') {
        if (/(verbs|resources|apiGroups):\s*\[[^\]]*['"]\*['"][^\]]*\]/i.test(doc) || /(verbs|resources|apiGroups):\s*[\r\n]+\s*-\s*['"]\*['"]/i.test(doc)) {
          findings.push(makeFinding({
            control: 'K8S-L6-02',
            layer: 'L6',
            seq: nextSeq('K8S-L6-02'),
            title: `RBAC wildcard (*) permissions in ${kind}/${name} (${file})`,
            severity: 'High',
            status: 'Validated',
            frameworks: ['CIS K8s 5.1.3', 'NIST 800-190 4.4.3', 'MITRE ATT&CK T1078'],
            command: cmdStr,
            evidenceText: `${kind}/${name} grants wildcard (*) verbs, resources, or apiGroups.`,
            file,
            impact: 'Compromised ServiceAccount can escalate privileges or dump all cluster secrets.',
            preconditions: 'Access to bound ServiceAccount token.',
            fix_summary: 'Replace wildcards with explicit minimal apiGroups, resources, resourceNames, and verbs.',
            verification: 'Verify with kubectl auth can-i --list and re-run audit-l1-l7.mjs --layer L6.'
          }));
        }
      }

      if (kind === 'ClusterRoleBinding' || kind === 'RoleBinding') {
        if (/name:\s*['"]?(cluster-admin|system:masters)['"]?/i.test(doc)) {
          findings.push(makeFinding({
            control: 'K8S-L6-02',
            layer: 'L6',
            seq: nextSeq('K8S-L6-02'),
            title: `Standing cluster-admin / system:masters binding in ${kind}/${name} (${file})`,
            severity: 'Critical',
            status: 'Validated',
            frameworks: ['CIS K8s 5.1.1', 'NIST 800-190 4.4.3', 'MITRE ATT&CK T1078,T1098'],
            command: cmdStr,
            evidenceText: `${kind}/${name} binds cluster-admin or system:masters.`,
            file,
            impact: 'Full cluster takeover if bound subject or ServiceAccount is compromised.',
            preconditions: 'Compromise of bound identity or pod.',
            fix_summary: 'Replace cluster-admin/system:masters with tightly scoped namespace Role/RoleBinding.',
            verification: 'Re-run audit-l1-l7.mjs --layer L6.'
          }));
        }
      }

      if ((workloadKinds.has(kind) || kind === 'ServiceAccount') && !/automountServiceAccountToken:\s*false/i.test(doc)) {
        findings.push(makeFinding({
          control: 'K8S-L6-02',
          layer: 'L6',
          seq: nextSeq('K8S-L6-02'),
          title: `ServiceAccount token automount not disabled on ${kind}/${name} (${file})`,
          severity: 'Medium',
          status: 'Validated',
          frameworks: ['CIS K8s 5.1.6', 'MITRE ATT&CK T1552.007'],
          command: cmdStr,
          evidenceText: `${kind}/${name} does not set automountServiceAccountToken: false.`,
          file,
          impact: 'Mounted Kubernetes JWT token inside container increases lateral-movement risk after app compromise.',
          preconditions: 'File read or RCE inside pod.',
          fix_summary: 'Set automountServiceAccountToken: false on ServiceAccounts and Pods unless API access is required.',
          verification: 'Re-run audit-l1-l7.mjs --layer L6.'
        }));
      }

      if (kind === 'Secret' && /^\s*(data|stringData):/m.test(doc) && !/\.(example|sample|template)\.y?a?ml$/i.test(file)) {
        findings.push(makeFinding({
          control: 'K8S-L6-03',
          layer: 'L6',
          seq: nextSeq('K8S-L6-03'),
          title: `Plaintext Kubernetes Secret manifest committed in ${file}`,
          severity: 'High',
          status: 'Validated',
          frameworks: ['CIS K8s 5.4.1', 'NIST 800-190 4.2.4', 'MITRE ATT&CK T1552.001'],
          command: cmdStr,
          evidenceText: `kind: Secret (${name}) includes static data/stringData fields in repository manifest.`,
          file,
          impact: 'Base64/plaintext credentials in Git are exposed to anyone with repository read access and persist in git history.',
          preconditions: 'Read access to Git repository or CI artifacts.',
          fix_summary: 'Remove static Secret from Git, rotate credentials, and use ExternalSecret (ESO) or Secrets Store CSI Driver.',
          verification: 'Re-run audit-l1-l7.mjs --layer L6.'
        }));
      }
    }

    // L7: Admission Policies & Retired ingress-nginx
    if (allowLayer('L7')) {
      if (kind === 'ValidatingAdmissionPolicy' || kind === 'ValidatingPolicy') {
        hasModernAdmissionPolicy = true;
      }

      if (kind === 'ClusterPolicy' && /kyverno\.io/i.test(doc)) {
        findings.push(makeFinding({
          control: 'K8S-L7-01',
          layer: 'L7',
          seq: nextSeq('K8S-L7-01'),
          title: `Deprecated Kyverno ClusterPolicy used in ${file}`,
          severity: 'Medium',
          status: 'Validated',
          frameworks: ['CIS K8s 5.7.1', 'NIST 800-190 4.3.1'],
          command: cmdStr,
          evidenceText: `Kyverno ClusterPolicy/${name} detected; prefer modern ValidatingPolicy or Kubernetes native ValidatingAdmissionPolicy.`,
          file,
          impact: 'Relying on deprecated policy APIs creates upgrade breakage and drift from CEL-native enforcement.',
          preconditions: 'Cluster upgrade to newer Kyverno/Kubernetes releases.',
          fix_summary: 'Migrate ClusterPolicy to Kyverno ValidatingPolicy (policies.kyverno.io) or Kubernetes ValidatingAdmissionPolicy (CEL).',
          verification: 'Re-run audit-l1-l7.mjs --layer L7.'
        }));
      }

      if (
        (kind === 'Ingress' && (/ingressClassName:\s*['"]?nginx['"]?/i.test(doc) || /kubernetes\.io\/ingress\.class:\s*['"]?nginx['"]?/i.test(doc))) ||
        (kind === 'IngressClass' && /controller:\s*['"]?k8s\.io\/ingress-nginx['"]?/i.test(doc))
      ) {
        findings.push(makeFinding({
          control: 'K8S-L7-02',
          layer: 'L7',
          seq: nextSeq('K8S-L7-02'),
          title: `Retired ingress-nginx controller referenced in ${kind}/${name} (${file})`,
          severity: 'Medium',
          status: 'Validated',
          frameworks: ['CIS K8s 5.7.3', 'NIST 800-190 4.2.5', 'MITRE ATT&CK T1190'],
          command: cmdStr,
          evidenceText: `${kind}/${name} references retired ingress-nginx class/controller.`,
          file,
          impact: 'Retired ingress controllers stop receiving timely security patches for edge RCE/smuggling CVEs.',
          preconditions: 'Internet-facing ingress traffic routed through retired controller.',
          fix_summary: 'Migrate Ingress resources to Kubernetes Gateway API (GatewayClass, Gateway, HTTPRoute) with Envoy Gateway or Cilium.',
          verification: 'Re-run audit-l1-l7.mjs --layer L7 and verify HTTPRoute serves traffic.'
        }));
      }
    }

    // AI: Agent & LLM Pod Isolation
    if (allowLayer('AI') && workloadKinds.has(kind)) {
      const isAiWorkload = /workload:\s*['"]?(ai-agent|llm|inference|mcp-agent)['"]?/i.test(doc) || /(ai-agent|llm-agent|agent-sandbox)/i.test(name);
      if (isAiWorkload) {
        const aiGaps = [];
        if (!/runtimeClassName:\s*['"]?(gvisor|kata|kata-containers|firecracker)['"]?/i.test(doc)) {
          aiGaps.push('missing sandboxed runtimeClassName (gvisor/kata)');
        }
        if (!/automountServiceAccountToken:\s*false/i.test(doc)) {
          aiGaps.push('automountServiceAccountToken not false');
        }
        if (aiGaps.length > 0) {
          findings.push(makeFinding({
            control: 'K8S-AI-01',
            layer: 'AI',
            seq: nextSeq('K8S-AI-01'),
            title: `AI/LLM agent pod lacks sandbox isolation in ${kind}/${name} (${file})`,
            severity: 'Critical',
            status: 'Validated',
            frameworks: ['OWASP LLM06', 'MITRE ATLAS AML.T0048', 'MITRE ATT&CK T1611'],
            command: cmdStr,
            evidenceText: `${kind}/${name} gaps: ${aiGaps.join('; ')}`,
            file,
            impact: 'Prompt injection leading to tool/code execution can escape default container runtime or query K8s API.',
            preconditions: 'Prompt injection or untrusted tool output processed by agent pod.',
            fix_summary: 'Set runtimeClassName: gvisor (or kata), automountServiceAccountToken: false, and block RFC1918 + IMDS egress.',
            verification: 'Re-run audit-l1-l7.mjs --layer AI and verify pod runtimeClassName.'
          }));
        }
      }
    }
  }

  // Cluster-bundle level checks for L6 default-deny NetworkPolicy and L7 admission policy
  if (allowLayer('L6') && hasWorkloadManifest && !hasDefaultDenyNetPol) {
    findings.push(makeFinding({
      control: 'K8S-L6-01',
      layer: 'L6',
      seq: nextSeq('K8S-L6-01'),
      title: hasAnyNetPol
        ? 'Kubernetes namespace lacks namespace-wide default-deny NetworkPolicy (only pod-scoped policy present)'
        : 'Kubernetes workload manifests missing default-deny NetworkPolicy',
      severity: hasAnyNetPol ? 'Medium' : 'High',
      status: 'Validated',
      frameworks: ['CIS K8s 5.3.2', 'NIST 800-190 4.3.5', 'MITRE ATT&CK T1046'],
      command: cmdStr,
      evidenceText: hasAnyNetPol
        ? 'Pod-scoped NetworkPolicy exists, but no namespace-wide default-deny (podSelector: {}) catches future unlabeled pods.'
        : 'Scanned Kubernetes workloads have no default-deny Ingress+Egress NetworkPolicy (podSelector: {}).',
      impact: 'Flat pod-to-pod networking (or future pods missing labels) enables unrestricted lateral movement and outbound exfiltration.',
      preconditions: 'Any pod compromised inside the namespace.',
      fix_summary: 'Deploy default-deny-all NetworkPolicy (podSelector: {}, policyTypes: [Ingress, Egress]) plus explicit DNS/peer allow rules.',
      verification: 'Re-run audit-l1-l7.mjs --layer L6 and kubectl get networkpolicy -A.'
    }));
  }

  if (allowLayer('L7') && requireAdmission && hasWorkloadManifest && !hasModernAdmissionPolicy) {
    findings.push(makeFinding({
      control: 'K8S-L7-01',
      layer: 'L7',
      seq: nextSeq('K8S-L7-01'),
      title: 'Kubernetes bundle missing ValidatingAdmissionPolicy / Kyverno ValidatingPolicy',
      severity: 'High',
      status: 'Validated',
      frameworks: ['CIS K8s 5.5.1', 'NIST 800-190 4.3.1', 'MITRE ATT&CK T1610'],
      command: cmdStr,
      evidenceText: 'No ValidatingAdmissionPolicy (CEL) or Kyverno ValidatingPolicy found alongside Kubernetes workloads.',
      impact: 'Misconfigured or unsigned pods are not blocked automatically at cluster admission time.',
      preconditions: 'Workload deployment bypassing CI checks.',
      fix_summary: 'Include ValidatingAdmissionPolicy (CEL) or Kyverno ValidatingPolicy enforcing digest-pinned non-root pods.',
      verification: 'Re-run audit-l1-l7.mjs --layer L7 --require-admission.'
    }));
  }

  // Strict schema validation on every emitted finding
  const schema = JSON.parse(fs.readFileSync(SCHEMA_PATH, 'utf8'));
  const schemaErrors = [];
  for (const f of findings) {
    const errs = validateAgainstFindingSchema(f, schema);
    if (errs.length > 0) schemaErrors.push({ finding_id: f.id, errors: errs });
  }

  return {
    tool: 'audit-l1-l7.mjs',
    version: '2.1.0',
    mode: 'A0_OBSERVE_READONLY',
    target: absTarget,
    layer_filter: layerFilter || 'ALL (L1-L7 + AI)',
    timestamp_utc: new Date().toISOString(),
    files_scanned: files.length,
    k8s_documents_scanned: k8sDocs.length,
    findings_count: findings.length,
    schema_valid: schemaErrors.length === 0,
    schema_errors: schemaErrors,
    findings
  };
}

// CLI entrypoint
if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const args = process.argv.slice(2);
  let target = '.';
  let format = 'text';
  let layer = null;
  let requireAdmission = false;
  let jsonOut = null;

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--format' && args[i + 1]) format = args[++i];
    else if (a === '--layer' && args[i + 1]) layer = args[++i];
    else if (a === '--json-out' && args[i + 1]) jsonOut = args[++i];
    else if (a === '--require-admission') requireAdmission = true;
    else if (!a.startsWith('-')) target = a;
  }

  const report = auditDirectory(target, { layer, requireAdmission });
  if (!report.schema_valid) {
    console.error('FATAL: Finding schema validation failed:', JSON.stringify(report.schema_errors, null, 2));
    process.exit(2);
  }

  if (jsonOut) {
    fs.writeFileSync(path.resolve(jsonOut), JSON.stringify(report, null, 2) + '\n', 'utf8');
  }

  if (format === 'json') {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(`=== A0 READ-ONLY L1-L7 + AI AUDIT (${report.timestamp_utc}) ===`);
    console.log(`Target: ${report.target} | Files: ${report.files_scanned} | K8s Docs: ${report.k8s_documents_scanned} | Findings: ${report.findings_count} | SchemaValid: ${report.schema_valid}`);
    for (const f of report.findings) {
      console.log(`  [${f.status.toUpperCase()} ${f.control} ${f.severity}] ${f.title}`);
      console.log(`    Evidence: ${f.evidence.redacted_output}`);
    }
    if (report.findings.length === 0) {
      console.log('  OK: Zero L1-L7 + AI findings detected.');
    }
  }
}
