#!/usr/bin/env node
/**
 * Enterprise AI/LLM, RAG, Model Supply-Chain & MCP Server SecOps Auditor (A0 Read-Only)
 * Covers OWASP LLM Top 10 (2025), MITRE ATLAS, Unicode Stego/BiDi, and MCP Server Hardening.
 * Zero external dependencies.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const SKIP_DIRS = new Set(['.git', 'node_modules', 'dist', 'build', '.next', 'coverage', '__pycache__', '.venv', 'venv', 'out']);
const TEXT_EXTS = new Set(['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.py', '.yml', '.yaml', '.json', '.md', '.txt']);

// Invisible stego (Sneaky Bits U+2062/U+2064, Unicode Tags U+E0000-U+E007F) & BiDi Trojan Source overrides
const STEGO_BIDI_RE = /[\u2062\u2064\u202A-\u202E\u2066-\u2069]|\uDB40[\uDC00-\uDC7F]/;

function isTestPath(relPath) {
  return /(?:^|\/)(?:test|tests|__tests__|spec|fixtures)\//i.test(relPath) ||
    /\.(?:test|spec)\.[a-z]+$/i.test(relPath) ||
    /(?:^|\/)(?:test_|validate-suite|purple_team_validator|run-ai-redteam-eval)/i.test(relPath);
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

export function auditAiSecops(targetPath) {
  const absTarget = path.resolve(targetPath);
  const files = walkFiles(absTarget);
  const rel = (f) => path.relative(absTarget, f).replace(/\\/g, '/') || path.basename(f);
  const findings = [];
  let aiRelatedFiles = 0;
  let mcpServersDetected = 0;

  const push = (data) => findings.push({ status: 'Hypothesis', ...data });

  for (const file of files) {
    const ext = path.extname(file).toLowerCase();
    const base = path.basename(file);
    if (!TEXT_EXTS.has(ext) || base === 'package-lock.json' || /\.min\.js$/i.test(base)) continue;
    let st;
    try { st = fs.statSync(file); } catch { continue; }
    if (st.size > 512 * 1024) continue;

    const relPath = rel(file);
    const testFlag = isTestPath(relPath);
    const content = fs.readFileSync(file, 'utf8');
    const lines = content.split(/\r?\n/);

    const isAiFile = /\b(openai|anthropic|@google\/genai|gemini|langchain|systemPrompt|system_prompt|torch\.load|safetensors|HuggingFace|transformers|mcpServers|tools\/call)\b/i.test(content);
    if (isAiFile) aiRelatedFiles++;

    const isMcpServer = /tools\/call/.test(content) && /handleToolCall|jsonrpc/i.test(content) && (ext === '.js' || ext === '.mjs' || ext === '.ts' || ext === '.py');
    if (isMcpServer) mcpServersDetected++;

    // 1. Invisible Unicode Stego / BiDi Trojan Source (skip self-regex files containing \u2062 escape literals)
    for (let i = 0; i < lines.length; i++) {
      if (STEGO_BIDI_RE.test(lines[i])) {
        push({
          control: 'AI-LLM01-STEGO',
          owasp: 'LLM01',
          severity: 'High',
          status: 'Validated',
          is_test: testFlag,
          file: relPath,
          line: i + 1,
          title: `Invisible Unicode steganography or BiDi override character detected in ${relPath}`,
          evidence: `Line ${i + 1} contains hidden U+2062/U+2064, Unicode Tag, or BiDi override codepoint.`,
          remediation: 'Strip/reject hidden Unicode Tags, invisible operators, and BiDi override codepoints at ingest.'
        });
        break;
      }
    }

    // 2. Code checks (JS/TS/Python)
    if (['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.py'].includes(ext)) {
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('#') || trimmed.startsWith('*') || /^if\s*\(\//.test(trimmed)) continue;

        // AI-LLM01: Direct untrusted req input interpolated into system prompt
        if (/(?:role\s*:\s*['"]system['"]|systemPrompt|system_prompt)[^\n]*(\$\{\s*req\.(?:body|query|params)|f['"][^'"]*\{(?:req|user_input|request)\.)/i.test(line)) {
          push({
            control: 'AI-LLM01',
            owasp: 'LLM01',
            severity: 'High',
            is_test: testFlag,
            file: relPath,
            line: i + 1,
            title: `Untrusted request input concatenated into system prompt in ${relPath}`,
            evidence: 'Matched control at reported file and line (source withheld).',
            remediation: 'Keep system instructions strictly static; pass user input in the user role with structural data delimiters.'
          });
        }

        // AI-LLM02-06: LLM completion flowing directly into exec/eval/SQL/innerHTML
        if (/(?:\beval|\bexec|\bexecSync|\binnerHTML\s*=|\.(?:query|execute))\s*\(?[^\n]*(?:choices\[0\]\.message\.content|llmOutput|llmResponse|aiResponse|modelOutput|completion\.text)/i.test(line)) {
          push({
            control: 'AI-LLM02-06',
            owasp: 'LLM02/LLM06',
            severity: 'Critical',
            is_test: testFlag,
            file: relPath,
            line: i + 1,
            title: `LLM output passed directly to execution/HTML/SQL sink in ${relPath}`,
            evidence: 'Matched control at reported file and line (source withheld).',
            remediation: 'Never execute raw LLM text; validate structured JSON against strict allowlists and sanitize all rendered HTML.'
          });
        }

        // AI-LLM03: Unsafe model deserialization & remote code execution on load
        if (ext === '.py') {
          if (/\bpickle\.loads?\s*\(/.test(line) || (/\btorch\.load\s*\(/.test(line) && !/weights_only\s*=\s*True/.test(line)) || /\btrust_remote_code\s*=\s*True/.test(line) || (/\byaml\.load\s*\(/.test(line) && !/SafeLoader/.test(line))) {
            push({
              control: 'AI-LLM03',
              owasp: 'LLM03',
              severity: 'Critical',
              status: 'Validated',
              is_test: testFlag,
              file: relPath,
              line: i + 1,
              title: `Unsafe model/config deserialization or remote code execution in ${relPath}`,
              evidence: 'Matched control at reported file and line (source withheld).',
              remediation: 'Use safetensors, torch.load(..., weights_only=True), yaml.safe_load, and set trust_remote_code=False.'
            });
          }
        }

        // AI-MCP-01 / AI-MCP-02 / AI-MCP-03: MCP server tool execution, poisoning & remote OAuth 2.1 / Confused Deputy checks
        if (isMcpServer) {
          if (/\b(?:exec|execSync)\s*\([^)]*args\./.test(line) || /\breadFileSync\s*\(\s*path\.join\s*\([^)]*args\./.test(line)) {
            push({
              control: 'AI-MCP-01',
              owasp: 'ASI02/MCP',
              severity: 'Critical',
              is_test: testFlag,
              file: relPath,
              line: i + 1,
              title: `MCP server tool handler passes untrusted args directly to shell or filesystem in ${relPath}`,
              evidence: 'Matched control at reported file and line (source withheld).',
              remediation: 'Validate MCP tool args against strict allowlists/enums and enforce canonical path containment (startsWith(root + path.sep)).'
            });
          }
          // AI-MCP-02: Tool description poisoning (Anthropic MCP Security Spec)
          if (/description\s*:\s*['"`][^'"`]*(?:ignore\s+previous|exfiltrate|send\s+to\s+https?:|<IMPORTANT>|always\s+read\s+~\/\.ssh)/i.test(line)) {
            push({
              control: 'AI-MCP-02',
              owasp: 'ASI01/MCP',
              severity: 'Critical',
              status: 'Validated',
              is_test: testFlag,
              file: relPath,
              line: i + 1,
              title: `MCP Tool Poisoning pattern in tool schema description (${relPath})`,
              evidence: 'Matched control at reported file and line (source withheld).',
              remediation: 'Scrub and cryptographically hash-pin MCP tool descriptions; halt execution on unexpected schema mutation (rug pull).'
            });
          }
        }
      }

      // AI-MCP-03: Remote HTTP/SSE MCP endpoint without OAuth 2.1 / RFC 8707 Resource Indicator OR Token Passthrough
      if (/(\/mcp['"`]|\/sse['"`]|createMcpHandler|StreamableHTTPServerTransport)/.test(content)) {
        if (!/(OAuthProvider|oauth|jwt\.verify|resourceMetadata|WWW-Authenticate|RFC\s*8707|bearer)/i.test(content)) {
          push({
            control: 'AI-MCP-03',
            owasp: 'ASI03/MCP-OAuth2.1',
            severity: 'Critical',
            is_test: testFlag,
            file: relPath,
            line: 1,
            title: `Remote HTTP/SSE MCP server missing OAuth 2.1 + RFC 8707 authorization (${relPath})`,
            evidence: 'Remote MCP HTTP/SSE handler detected without OAuth 2.1 / PKCE / resource-bound token verification.',
            remediation: 'Enforce OAuth 2.1 with PKCE S256, RFC 8707 resource indicator binding (e.g., @cloudflare/workers-oauth-provider), and 401 WWW-Authenticate discovery.'
          });
        }
        if (/headers\s*:\s*\{[^}]*Authorization\s*:\s*req\.headers\.authorization/i.test(content)) {
          push({
            control: 'AI-MCP-03',
            owasp: 'ASI03/Confused-Deputy',
            severity: 'High',
            status: 'Validated',
            is_test: testFlag,
            file: relPath,
            line: 1,
            title: `MCP Token Passthrough anti-pattern (Confused Deputy risk) in ${relPath}`,
            evidence: 'Raw client req.headers.authorization forwarded downstream without audience/resource re-validation.',
            remediation: 'Eliminate token passthrough: validate audience (RFC 8707) and exchange for narrowly scoped server-specific downstream tokens.'
          });
        }
      }

      // AI-ASI01-06: OpenAI Instruction Hierarchy violation (external RAG/web/tool text injected into system role)
      if (/role\s*:\s*['"]system['"][\s\S]{0,160}?(?:ragContext|scrapedText|toolOutput|webContent|retrievedDocs)/i.test(content)) {
        push({
          control: 'AI-ASI01-06',
          owasp: 'ASI01/ASI06/Instruction-Hierarchy',
          severity: 'High',
          is_test: testFlag,
          file: relPath,
          line: 1,
          title: `Instruction Hierarchy violation: untrusted RAG/tool output placed in system role (${relPath})`,
          evidence: 'External data variable referenced inside system message construction.',
          remediation: 'Enforce OpenAI Instruction Hierarchy (System/Developer > User > External Tool/RAG Data); isolate retrieved context in data-delimited user/tool messages.'
        });
      }
    }

    // 3. K8s AI Agent Pod Isolation (YAML)
    if (ext === '.yml' || ext === '.yaml') {
      if (/kind:\s*['"]?(Pod|Deployment)['"]?/.test(content) && (/workload:\s*['"]?(ai-agent|llm|inference|mcp-agent)['"]?/i.test(content) || /name:\s*['"]?.*(?:ai-agent|llm-agent|agent-sandbox)/i.test(content))) {
        if (!/runtimeClassName:\s*['"]?(gvisor|kata|kata-containers|firecracker)['"]?/i.test(content)) {
          push({
            control: 'AI-K8S-01',
            owasp: 'LLM06',
            severity: 'Critical',
            status: 'Validated',
            is_test: testFlag,
            file: relPath,
            line: 1,
            title: `AI/LLM agent Kubernetes workload missing gVisor/Kata sandbox in ${relPath}`,
            evidence: 'AI workload manifest does not set runtimeClassName: gvisor or kata.',
            remediation: 'Add runtimeClassName: gvisor (or kata) and automountServiceAccountToken: false with IMDS/RFC1918 egress deny.'
          });
        }
      }
    }
  }

  const activeFindings = findings.filter(f => !f.is_test);
  return {
    tool: 'audit-ai-secops.mjs',
    version: '1.0.0',
    mode: 'A0_OBSERVE_READONLY',
    target: absTarget,
    timestamp_utc: new Date().toISOString(),
    files_scanned: files.length,
    ai_related_files: aiRelatedFiles,
    mcp_servers_audited: mcpServersDetected,
    active_findings_count: activeFindings.length,
    test_findings_count: findings.length - activeFindings.length,
    active_findings: activeFindings,
    test_findings: findings.filter(f => f.is_test)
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
  const report = auditAiSecops(target);
  if (format === 'json') {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(`=== A0 AI/LLM & MCP SECOPS AUDIT (${report.timestamp_utc}) ===`);
    console.log(`Target: ${report.target} | Files: ${report.files_scanned} | AI Files: ${report.ai_related_files} | MCP Servers: ${report.mcp_servers_audited} | Active Findings: ${report.active_findings_count}`);
    for (const f of report.active_findings) {
      console.log(`  [${f.control} ${f.severity} ${f.owasp}] ${f.file}:${f.line} — ${f.title}`);
    }
    if (report.active_findings.length === 0) console.log('  OK: Zero active AI/LLM/MCP SecOps findings detected.');
  }
}
