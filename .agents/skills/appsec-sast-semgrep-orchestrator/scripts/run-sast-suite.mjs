#!/usr/bin/env node
/**
 * Enterprise Multi-Language SAST Orchestrator & SARIF 2.1.0 Exporter (A0 Read-Only)
 * Scans JS/TS, Python, SQL, and C/C++ with active-path vs test-path separation.
 * Zero external dependencies.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const SKIP_DIRS = new Set(['.git', 'node_modules', 'dist', 'build', '.next', 'coverage', '__pycache__', '.venv', 'venv', 'out', 'vendor']);
const CODE_EXTS = new Set(['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.py', '.cpp', '.cc', '.c', '.h', '.hpp']);

const RULES = [
  {
    id: 'SAST-SQLI-01',
    cwe: 'CWE-89',
    severity: 'High',
    exts: ['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx'],
    re: /\.(?:query|execute|all|get|run|\$queryRawUnsafe)\s*\(\s*(?:`[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE|WHERE|FROM|DROP|ALTER)\b[^`]*\$\{[^}]+\}[^`]*`|['"][^'"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^'"]*['"]\s*\+)/i,
    title: 'Dynamic SQL string interpolation or concatenation in query sink',
    remediation: 'Use parameterized placeholders (?, $1) and bind untrusted values as an argument array.'
  },
  {
    id: 'SAST-CMDI-01',
    cwe: 'CWE-78',
    severity: 'Critical',
    exts: ['.js', '.mjs', '.cjs', '.ts', '.py'],
    re: /(?:\b(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|[a-zA-Z_$][\w$.]*\s*\+)|\bos\.system\s*\(|\bsubprocess\.\w+\s*\([^)]*shell\s*=\s*True)/,
    title: 'Dynamic OS command execution via shell interpreter',
    remediation: 'Replace shell execution with execFile/spawn (JS) or subprocess.run([...], shell=False) (Python) using static argument arrays.'
  },
  {
    id: 'SAST-EVAL-01',
    cwe: 'CWE-95',
    severity: 'High',
    exts: ['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx'],
    re: /(?:(?<![.$\w])eval\s*\(|\bnew\s+Function\s*\(|\bvm\.runInNewContext\s*\()/,
    title: 'Dynamic code evaluation sink (eval / new Function / vm)',
    remediation: 'Eliminate dynamic code execution; use JSON.parse or safe expression parsers.'
  },
  {
    id: 'SAST-PATH-01',
    cwe: 'CWE-22',
    severity: 'High',
    exts: ['.js', '.mjs', '.cjs', '.ts'],
    re: /(?:\b(?:readFile|readFileSync|writeFile|writeFileSync|sendFile)\s*\([^)]*req\.(?:params|query|body)|\.startsWith\(\s*[A-Z_][A-Z0-9_]*DIR\s*\))/,
    title: 'Potential path traversal or sibling-directory prefix check bypass',
    remediation: 'Resolve canonical path with path.resolve(rootDir, input) and require safePath.startsWith(rootDir + path.sep).'
  },
  {
    id: 'SAST-JWT-01',
    cwe: 'CWE-347',
    severity: 'High',
    exts: ['.js', '.mjs', '.cjs', '.ts'],
    re: /\bjwt\.verify\s*\(\s*[^,]+,\s*[^,)]+\s*\)/,
    title: 'jwt.verify() invoked without explicit algorithms allowlist option',
    remediation: 'Pass explicit { algorithms: ["HS256"] } or asymmetric ["RS256"/"EdDSA"] option to jwt.verify().'
  },
  {
    id: 'SAST-SSRF-01',
    cwe: 'CWE-918',
    severity: 'High',
    exts: ['.js', '.mjs', '.cjs', '.ts'],
    re: /\b(?:fetch|axios\.(?:get|post|put|delete|request))\s*\(\s*req\.(?:query|body|params)\b/,
    title: 'Outbound HTTP request directly driven by user-controlled req parameter',
    remediation: 'Validate URL scheme (https only), enforce host allowlist, and block private RFC1918/loopback/169.254.169.254 IPs post-DNS resolution.'
  },
  {
    id: 'SAST-XSS-01',
    cwe: 'CWE-79',
    severity: 'Medium',
    exts: ['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx'],
    re: /(?:\bdangerouslySetInnerHTML\b|\.innerHTML\s*=\s*(?!['"`]\s*['"`]\s*[;,\n])|\bdocument\.write\s*\()/,
    title: 'Unsafe HTML injection sink (innerHTML / dangerouslySetInnerHTML / document.write)',
    remediation: 'Use textContent/React JSX escaping or sanitize HTML strictly with DOMPurify before rendering.'
  },
  {
    id: 'SAST-CORS-01',
    cwe: 'CWE-942',
    severity: 'High',
    exts: ['.js', '.mjs', '.cjs', '.ts'],
    re: /origin\s*:\s*(?:true|['"]\*['"])[\s\S]{0,80}?credentials\s*:\s*true|credentials\s*:\s*true[\s\S]{0,80}?origin\s*:\s*(?:true|['"]\*['"])/,
    title: 'Permissive CORS wildcard/reflected origin paired with credentials: true',
    remediation: 'Restrict CORS origin to an explicit trusted origin allowlist whenever credentials: true is enabled.'
  },
  {
    id: 'SAST-CRYPTO-01',
    cwe: 'CWE-295',
    severity: 'High',
    exts: ['.js', '.mjs', '.cjs', '.ts', '.py'],
    re: /(?:\brejectUnauthorized\s*:\s*false\b|\bverify\s*=\s*False\b)/,
    title: 'TLS certificate validation disabled (rejectUnauthorized: false / verify=False)',
    remediation: 'Remove TLS bypass and configure trusted CA certificates instead.'
  },
  {
    id: 'SAST-CPP-01',
    cwe: 'CWE-120',
    severity: 'High',
    exts: ['.cpp', '.cc', '.c', '.h', '.hpp'],
    re: /\b(?:strcpy|strcat|sprintf|gets)\s*\(/,
    title: 'Unbounded C/C++ buffer copy/format function (buffer overflow risk)',
    remediation: 'Replace with bounded alternatives (snprintf, std::string, std::copy_n) and enforce explicit buffer length checks.'
  }
];

function isTestPath(relPath) {
  return /(?:^|\/)(?:test|tests|__tests__|spec|specs|fixtures|mocks)\//i.test(relPath) ||
    /\.(?:test|spec)\.[a-z]+$/i.test(relPath) ||
    /(?:^|\/)(?:test[_-]|verify[_-]|validate-suite|purple_team_validator|run-ai-redteam-eval)/i.test(relPath);
}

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

export function runSastSuite(targetPath, options = {}) {
  const absTarget = path.resolve(targetPath);
  const files = walkFiles(absTarget);
  const rel = (f) => path.relative(absTarget, f).replace(/\\/g, '/') || path.basename(f);
  const findings = [];
  let codeFilesScanned = 0;

  for (const file of files) {
    const ext = path.extname(file).toLowerCase();
    const base = path.basename(file);
    if (!CODE_EXTS.has(ext) || /\.min\.js$/i.test(base)) continue;
    let st;
    try { st = fs.statSync(file); } catch { continue; }
    if (st.size > 512 * 1024) continue;

    codeFilesScanned++;
    const relPath = rel(file);
    const testFlag = isTestPath(relPath);
    const content = fs.readFileSync(file, 'utf8');
    const lines = content.split(/\r?\n/);

    // Semantic helper: collect pure static const string identifiers (zero ${ interpolation) to eliminate static-script/CSS dangerouslySetInnerHTML false positives
    const staticConsts = new Set();
    for (const m of content.matchAll(/\bconst\s+([A-Z_][A-Z0-9_]*)\s*=\s*(?:`([^`$]*)`|'([^']*)'|"([^"]*)")\s*;/g)) {
      staticConsts.add(m[1]);
    }

    // Semantic helper: collect intra-file tainted identifiers assigned from req.body/req.query/req.params
    const taintedVars = new Set();
    for (const m of content.matchAll(/\b(?:const|let|var)\s+([a-zA-Z_$][\w$]*)\s*=\s*req\.(?:body|query|params)\b/g)) {
      taintedVars.add(m[1]);
    }
    for (const m of content.matchAll(/\b(?:const|let|var)\s*\{\s*([^}]+)\}\s*=\s*req\.(?:body|query|params)\b/g)) {
      for (const tok of m[1].split(',')) {
        const name = tok.split(':').pop().split('=')[0].trim();
        if (/^[a-zA-Z_$][\w$]*$/.test(name)) taintedVars.add(name);
      }
    }

    for (const rule of RULES) {
      if (!rule.exts.includes(ext)) continue;
      if (rule.id === 'SAST-CORS-01') {
        const m = rule.re.exec(content);
        if (m) {
          const lineNum = content.slice(0, m.index).split(/\r?\n/).length;
          findings.push({
            rule_id: rule.id,
            cwe: rule.cwe,
            severity: rule.severity,
            status: 'Hypothesis',
            is_test: testFlag,
            file: relPath,
            line: lineNum,
            title: rule.title,
            snippet: m[0].replace(/\s+/g, ' ').slice(0, 140),
            remediation: rule.remediation
          });
        }
        continue;
      }

      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('*') || trimmed.startsWith('#') || /^(?:re|title|remediation|message)\s*:/.test(trimmed)) continue;
        if (rule.re.test(line)) {
          // Suppress dangerouslySetInnerHTML when bound strictly to a verified static const literal, regex-literal inspection, or empty innerHTML = '' reset
          if (rule.id === 'SAST-XSS-01') {
            if (/\.innerHTML\s*=\s*(?:''|""|``)\s*;?\s*$/.test(trimmed)) continue;
            if (/\/[^/\n]*dangerouslySetInnerHTML[^/\n]*\//.test(line)) continue;
            const dMatch = line.match(/dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*([A-Z_][A-Z0-9_]*)\s*\}\}/);
            if (dMatch && staticConsts.has(dMatch[1])) continue;
          }
          findings.push({
            rule_id: rule.id,
            cwe: rule.cwe,
            severity: rule.severity,
            status: 'Hypothesis',
            is_test: testFlag,
            file: relPath,
            line: i + 1,
            title: rule.title,
            snippet: trimmed.slice(0, 140),
            remediation: rule.remediation
          });
        }
      }
    }

    // Intra-file multi-line taint check: tainted req variable passed into exec/fetch/readFile/eval sinks
    if (taintedVars.size > 0 && ['.js', '.mjs', '.cjs', '.ts'].includes(ext)) {
      const taintPattern = new RegExp(`\\b(exec|execSync|fetch|axios\\.(?:get|post)|readFileSync|sendFile)\\s*\\(\\s*(?:${[...taintedVars].join('|')})\\b`);
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('*')) continue;
        const tm = taintPattern.exec(line);
        if (tm && !findings.some(f => f.file === relPath && f.line === i + 1)) {
          const sink = tm[1];
          const isCmd = sink.startsWith('exec');
          const isSsrf = sink.startsWith('fetch') || sink.startsWith('axios');
          findings.push({
            rule_id: isCmd ? 'SAST-CMDI-01' : isSsrf ? 'SAST-SSRF-01' : 'SAST-PATH-01',
            cwe: isCmd ? 'CWE-78' : isSsrf ? 'CWE-918' : 'CWE-22',
            severity: isCmd ? 'Critical' : 'High',
            status: 'Hypothesis',
            is_test: testFlag,
            file: relPath,
            line: i + 1,
            title: `Intra-file tainted request variable passed into ${sink}() sink`,
            snippet: trimmed.slice(0, 140),
            remediation: 'Validate/allowlist tainted request values before passing to shell, HTTP, or filesystem sinks.'
          });
        }
      }
    }
  }

  const activeFindings = findings.filter(f => !f.is_test);
  const testFindings = findings.filter(f => f.is_test);

  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'devsecops-sast-orchestrator',
            version: '1.0.0',
            rules: RULES.map(r => ({
              id: r.id,
              shortDescription: { text: r.title },
              properties: { cwe: r.cwe, severity: r.severity }
            }))
          }
        },
        results: activeFindings.map(f => ({
          ruleId: f.rule_id,
          level: f.severity === 'Critical' || f.severity === 'High' ? 'error' : 'warning',
          message: { text: `${f.title} (${f.cwe}) — ${f.remediation}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: f.line }
              }
            }
          ]
        }))
      }
    ]
  };

  if (options.sarifOut) {
    fs.writeFileSync(path.resolve(options.sarifOut), JSON.stringify(sarif, null, 2) + '\n', 'utf8');
  }

  return {
    tool: 'run-sast-suite.mjs',
    version: '1.0.0',
    mode: 'A0_OBSERVE_READONLY',
    target: absTarget,
    timestamp_utc: new Date().toISOString(),
    code_files_scanned: codeFilesScanned,
    active_findings_count: activeFindings.length,
    test_findings_count: testFindings.length,
    sarif_valid: sarif.version === '2.1.0' && Array.isArray(sarif.runs),
    active_findings: activeFindings,
    test_findings: testFindings
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const args = process.argv.slice(2);
  let target = '.';
  let format = 'text';
  let sarifOut = null;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--format' && args[i + 1]) format = args[++i];
    else if (args[i] === '--sarif-out' && args[i + 1]) sarifOut = args[++i];
    else if (!args[i].startsWith('-')) target = args[i];
  }
  const report = runSastSuite(target, { sarifOut });
  if (format === 'json') {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(`=== A0 SAST SCAN (${report.timestamp_utc}) ===`);
    console.log(`Target: ${report.target} | Code Files: ${report.code_files_scanned} | Active Findings: ${report.active_findings_count} | Isolated Test Matches: ${report.test_findings_count}`);
    for (const f of report.active_findings) {
      console.log(`  [${f.rule_id} ${f.severity} ${f.cwe}] ${f.file}:${f.line} — ${f.title}`);
    }
    if (report.active_findings.length === 0) console.log('  OK: Zero active-path SAST findings detected.');
  }
}
