#!/usr/bin/env node
/**
 * L6 Staff Architecture Surface Discoverer & STRIDE / MITRE ATLAS / Google SAIF Threat Model Generator (A0 Read-Only)
 * Inspects actual repository files to build an evidence-grounded Threat Model + Mermaid diagram + control mapping.
 * Zero external dependencies.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const SKIP_DIRS = new Set(['.git', 'node_modules', 'dist', 'build', '.next', 'coverage', '__pycache__', '.venv', 'venv']);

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

export function generateThreatModel(targetPath) {
  const abs = path.resolve(targetPath);
  const name = path.basename(abs);
  const files = walkFiles(abs);
  const rels = files.map(f => path.relative(abs, f).replace(/\\/g, '/'));

  const surface = {
    web_api: rels.some(r => /(?:routes|server|worker|api)\b/i.test(r) && /\.(js|mjs|ts|py)$/i.test(r)),
    database: rels.some(r => /(?:schema\.sql|sqlite|postgres|prisma|drizzle|d1_databases)/i.test(r)),
    docker: rels.some(r => /(?:^|\/)dockerfile/i.test(r)),
    kubernetes: rels.some(r => /(?:^|\/)k8s\//i.test(r) && /\.y?a?ml$/i.test(r)),
    cloudflare_worker: rels.some(r => /(?:^|\/)wrangler\.(?:jsonc|toml)$/i.test(r)),
    github_actions: rels.some(r => r.startsWith('.github/workflows/')),
    terraform: rels.some(r => /\.tf$/i.test(r)),
    cpp_native: rels.some(r => /\.(cpp|cc|c|h|hpp)$/i.test(r)),
    ai_llm: false,
    mcp_server: false,
    auth_jwt_oidc: false
  };

  for (const f of files) {
    const ext = path.extname(f).toLowerCase();
    if (!['.js', '.mjs', '.cjs', '.ts', '.tsx', '.py', '.jsonc', '.toml'].includes(ext)) continue;
    let st;
    try { st = fs.statSync(f); } catch { continue; }
    if (st.size > 256 * 1024) continue;
    const txt = fs.readFileSync(f, 'utf8');
    if (/\b(openai|anthropic|@google\/genai|gemini|langchain|systemPrompt|safetensors)\b/i.test(txt)) surface.ai_llm = true;
    if (/tools\/call/.test(txt) && /jsonrpc/i.test(txt)) surface.mcp_server = true;
    if (/\b(jsonwebtoken|jwt\.verify|webauthn|oauth|totp|bcrypt|argon2)\b/i.test(txt)) surface.auth_jwt_oidc = true;
    if (/d1_databases|sqlite3|better-sqlite3|pg\.Pool|sequelize/i.test(txt)) surface.database = true;
  }

  const threats = [];
  if (surface.web_api || surface.auth_jwt_oidc) {
    threats.push({
      id: 'TM-01', stride: 'Spoofing / Elevation of Privilege', framework: 'OWASP ASVS / MITRE T1078',
      threat: 'Broken object-level authorization (IDOR/BOLA), JWT alg confusion, or mass assignment on API routes',
      control: 'Enforce tenant/user ownership at data layer, pin JWT algorithms, validate DTOs with strict allowlists',
      verifier: 'appsec-sast-semgrep-orchestrator + bug-bounty-validator-gate (7-Q Gate)'
    });
  }
  if (surface.database) {
    threats.push({
      id: 'TM-02', stride: 'Tampering / Information Disclosure', framework: 'CWE-89 / CWE-345 / MITRE T1190',
      threat: 'SQL/NoSQL injection or host-level credential row tampering bypassing application authorization',
      control: 'Parameterized queries everywhere; Ed25519 credential row sealing or external OIDC IdP + least-privilege DB roles',
      verifier: 'run-sast-suite.mjs + staging SQLi/tamper probes'
    });
  }
  if (surface.docker || surface.kubernetes) {
    threats.push({
      id: 'TM-03', stride: 'Elevation of Privilege', framework: 'NIST 800-190 / CIS K8s / MITRE T1611',
      threat: 'Container escape via root UID, privileged flags, mutable image tags, or missing NetworkPolicy/IMDS block',
      control: 'Digest-pinned multi-stage non-root images, PSA restricted, default-deny NetworkPolicy + 169.254.0.0/16 block, CEL ValidatingAdmissionPolicy',
      verifier: 'container-k8s-hardening (audit-l1-l7.mjs)'
    });
  }
  if (surface.cloudflare_worker || surface.terraform) {
    threats.push({
      id: 'TM-04', stride: 'Information Disclosure / SSRF', framework: 'Cloudflare Zero Trust / CIS Cloud / MITRE T1552',
      threat: 'Hardcoded secrets in IaC/Wrangler vars, SSRF via unrestricted worker fetch, or IAM wildcard escalation',
      control: 'wrangler secret put, global_fetch_strictly_public, observability + cpu_ms limits, Terraform IAM least privilege & IMDSv2',
      verifier: 'cloud-iac-iam-hardening (audit-cloud-iac.mjs)'
    });
  }
  if (surface.ai_llm || surface.mcp_server) {
    threats.push({
      id: 'TM-05', stride: 'Tampering / Elevation of Privilege', framework: 'OWASP ASI01-ASI06 / Google SAIF / Anthropic MCP / OpenAI Instruction Hierarchy',
      threat: 'Indirect prompt injection (Agent Goal Hijack), Unicode steganography, MCP tool poisoning/rug pull, or Confused Deputy token passthrough',
      control: 'Instruction Hierarchy separation, deterministic MCP Policy Proxy (SHA-256 tool pinning, OAuth 2.1 + RFC 8707, HITL gates, DLP redaction), gVisor/Kata sandbox',
      verifier: 'ai-llm-secops-guardrails + ai-llm-redteam-and-mcp-proxy (20-scenario ASR=0% eval)'
    });
  }
  if (surface.github_actions || files.length > 0) {
    threats.push({
      id: 'TM-06', stride: 'Tampering (Supply Chain)', framework: 'SLSA v1.0 L3 / NIST SSDF PW.4 / MITRE T1195.002',
      threat: 'Compromised upstream CI action tag, malicious npm postinstall hook, or unverified dependency tarball',
      control: '40-char SHA-pinned reusable workflow_call, npm ci --ignore-scripts, HTTPS+SRI lockfiles, CycloneDX 1.5 SBOM, Cosign + SLSA provenance',
      verifier: 'supply-chain-sbom-governance (audit-supply-chain.mjs) + audit-l1-l7.mjs --layer L2/L3'
    });
  }
  if (surface.cpp_native) {
    threats.push({
      id: 'TM-07', stride: 'Tampering / DoS', framework: 'CWE-120 / CWE-787',
      threat: 'Memory corruption or buffer overflow in native C/C++ DSP/plugin code paths',
      control: 'Eliminate unbounded strcpy/sprintf/gets; compile with ASan/UBSan + stack protector and run fuzz/unit harnesses',
      verifier: 'appsec-sast-semgrep-orchestrator (SAST-CPP-01)'
    });
  }

  const mermaidLines = ['```mermaid', 'flowchart LR', '  U["Untrusted External Actor"] -->|TLS / Auth Boundary| Edge["Edge / Gateway / API"]'];
  if (surface.cloudflare_worker) mermaidLines.push('  Edge --> CF["Cloudflare Worker / Durable Objects"]');
  if (surface.web_api) mermaidLines.push('  Edge --> App["Application Service (L4 Sandbox)"]');
  if (surface.database) mermaidLines.push('  App -->|Parameterized SQL / Sealed Creds| DB["Database / Vault"]');
  if (surface.ai_llm) mermaidLines.push('  App -->|Instruction Hierarchy| LLM["LLM / AI Gateway"]');
  if (surface.mcp_server) mermaidLines.push('  LLM -->|OAuth 2.1 + RFC 8707 + Tool Pinning| MCP["MCP Policy Proxy & Tools"]');
  mermaidLines.push('```');

  const md = [
    `# Security Threat Model & Architecture ADR: ${name}`,
    '',
    `- **Generated (A0 Read-Only):** ${new Date().toISOString()}`,
    `- **Target:** \`${abs}\``,
    `- **Detected Architecture Surface:** ${Object.entries(surface).filter(([, v]) => v).map(([k]) => `\`${k}\``).join(', ') || 'minimal static repo'}`,
    '',
    '## 1. Trust Boundary Diagram',
    ...mermaidLines,
    '',
    '## 2. STRIDE / MITRE ATLAS / Google SAIF Threat Matrix',
    '| ID | STRIDE | Framework | Threat | Architectural Invariant | Automated Verifier |',
    '|---|---|---|---|---|---|',
    ...threats.map(t => `| \`${t.id}\` | ${t.stride} | ${t.framework} | ${t.threat} | ${t.control} | ${t.verifier} |`),
    ''
  ].join('\n');

  return { project: name, surface, threat_count: threats.length, threats, markdown: md };
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const args = process.argv.slice(2);
  let target = '.';
  let out = null;
  let format = 'md';
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--out' && args[i + 1]) out = args[++i];
    else if (args[i] === '--format' && args[i + 1]) format = args[++i];
    else if (!args[i].startsWith('-')) target = args[i];
  }
  const tm = generateThreatModel(target);
  if (out) fs.writeFileSync(path.resolve(out), tm.markdown, 'utf8');
  if (format === 'json') console.log(JSON.stringify(tm, null, 2));
  else console.log(tm.markdown);
}
