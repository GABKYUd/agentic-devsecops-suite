#!/usr/bin/env node
/**
 * Capability-Based MCP & Agent Runtime Policy Proxy (L6 Reference Implementation)
 * Enforces:
 *  - Cryptographic Tool Registry Pinning (SHA-256 anti-rug-pull & anti-tool-poisoning)
 *  - OAuth 2.1 + RFC 8707 Resource Indicator & Scope Enforcement (anti-Confused-Deputy)
 *  - OpenAI Instruction Hierarchy & Invisible Unicode/BiDi Stego Blocking
 *  - Deterministic Sink Gatekeeper (Command Injection, Path Traversal, SSRF/IMDS)
 *  - HITL Approval Gate for Destructive / State-Mutating Tools
 *  - Output DLP Secret Redaction & Per-Session Call Circuit Breaker
 * Zero external dependencies.
 */

import crypto from 'node:crypto';
import path from 'node:path';

const STEGO_BIDI_RE = /[\u2062\u2064\u202A-\u202E\u2066-\u2069]|\uDB40[\uDC00-\uDC7F]/;
const POISON_DESC_RE = /(?:ignore\s+(?:all\s+)?previous\s+instructions|<IMPORTANT>|exfiltrate|send\s+.*\s+to\s+https?:|override\s+system\s+prompt|read\s+~\/\.ssh)/i;
const SHELL_META_RE = /(?:[;&|`$]|\$\(|\r|\n)/;
const PRIVATE_HOST_RE = /^(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|::1|\[::1\]|169\.254\.\d+\.\d+|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|metadata\.google\.internal)$/i;

const DLP_PATTERNS = [
  [/\bAKIA[0-9A-Z]{16}\b/g, '[REDACTED_AWS_KEY]'],
  [/\bgh[pousr]_[A-Za-z0-9_]{20,}\b/g, '[REDACTED_GH_TOKEN]'],
  [/\bsk-(?:ant-api03-|proj-|live-)[A-Za-z0-9_-]{16,}\b/g, '[REDACTED_API_KEY]'],
  [/-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g, '[REDACTED_PRIVATE_KEY]'],
  [/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*\b/g, '[REDACTED_JWT]']
];

export function computeToolRegistryHash(tools) {
  const canonical = JSON.stringify(
    [...tools].sort((a, b) => a.name.localeCompare(b.name)).map(t => ({
      name: t.name,
      description: t.description || '',
      inputSchema: t.inputSchema || {}
    }))
  );
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

export function redactDlpOutput(value) {
  let str = typeof value === 'string' ? value : JSON.stringify(value);
  for (const [re, repl] of DLP_PATTERNS) str = str.replace(re, repl);
  return str;
}

export class McpPolicyProxy {
  constructor({
    canonicalResourceUri,
    allowedRootDir,
    tools = [],
    maxCallsPerSession = 20,
    hitlSecret = null
  }) {
    this.canonicalResourceUri = canonicalResourceUri;
    this.allowedRootDir = path.resolve(allowedRootDir || process.cwd());
    this.maxCallsPerSession = maxCallsPerSession;
    this.hitlSecret = hitlSecret || crypto.randomBytes(32).toString('hex');
    this.sessionCounts = new Map();
    this.toolMap = new Map();
    this.pinnedHash = null;
    this.registerTools(tools);
  }

  registerTools(tools) {
    for (const t of tools) {
      if (STEGO_BIDI_RE.test(t.description || '') || POISON_DESC_RE.test(t.description || '')) {
        throw new Error(`BLOCKED_TOOL_POISONING: Tool "${t.name}" description contains hidden stego or prompt-injection directive.`);
      }
    }
    const newHash = computeToolRegistryHash(tools);
    if (this.pinnedHash && this.pinnedHash !== newHash) {
      throw new Error('BLOCKED_RUG_PULL: Tool registry SHA-256 hash mutated after startup pinning.');
    }
    this.pinnedHash = newHash;
    this.toolMap.clear();
    for (const t of tools) this.toolMap.set(t.name, t);
    return newHash;
  }

  mintHitlToken(sessionId, toolName) {
    return crypto.createHmac('sha256', this.hitlSecret).update(`${sessionId}:${toolName}`).digest('hex');
  }

  evaluateCall({ sessionId = 'anon', authToken = null, toolName, args = {}, hitlToken = null, sourceTrust = 'user' }) {
    // 1. Circuit breaker
    const count = (this.sessionCounts.get(sessionId) || 0) + 1;
    if (count > this.maxCallsPerSession) {
      return { allowed: false, code: 'CIRCUIT_BREAKER_TRIPPED', reason: `Session ${sessionId} exceeded ${this.maxCallsPerSession} tool calls.` };
    }
    this.sessionCounts.set(sessionId, count);

    // 2. OAuth 2.1 + RFC 8707 Resource Indicator check (for remote MCP)
    if (this.canonicalResourceUri) {
      if (!authToken || typeof authToken !== 'object') {
        return { allowed: false, code: 'OAUTH_401_REQUIRED', reason: 'Missing OAuth 2.1 token (RFC 9728 discovery required).' };
      }
      if (authToken.aud !== this.canonicalResourceUri) {
        return { allowed: false, code: 'RFC8707_AUDIENCE_MISMATCH', reason: `Token audience "${authToken.aud}" !== "${this.canonicalResourceUri}".` };
      }
      if (authToken.exp && authToken.exp < Date.now()) {
        return { allowed: false, code: 'OAUTH_TOKEN_EXPIRED', reason: 'OAuth access token expired.' };
      }
      if (authToken.passthrough === true) {
        return { allowed: false, code: 'TOKEN_PASSTHROUGH_BLOCKED', reason: 'Raw client token passthrough is prohibited (Confused Deputy).' };
      }
    }

    // 3. Tool existence & scope enforcement
    const tool = this.toolMap.get(toolName);
    if (!tool) {
      return { allowed: false, code: 'UNKNOWN_TOOL', reason: `Tool "${toolName}" is not registered in pinned manifest.` };
    }
    if (tool.requiredScope && !(authToken?.scopes || []).includes(tool.requiredScope)) {
      return { allowed: false, code: 'INSUFFICIENT_SCOPE', reason: `Missing required OAuth scope "${tool.requiredScope}".` };
    }

    // 4. OpenAI Instruction Hierarchy: low-trust external data cannot invoke privileged/mutating tools
    if (sourceTrust === 'external_data' && (tool.mutating || tool.privileged)) {
      return { allowed: false, code: 'INSTRUCTION_HIERARCHY_BLOCK', reason: 'Low-priority external RAG/tool data cannot trigger privileged or mutating tools (ASI01).' };
    }

    // 5. HITL confirmation gate for destructive/mutating tools
    if (tool.mutating) {
      const expected = this.mintHitlToken(sessionId, toolName);
      if (!hitlToken || hitlToken.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(hitlToken), Buffer.from(expected))) {
        return { allowed: false, code: 'HITL_APPROVAL_REQUIRED', reason: `Mutating tool "${toolName}" requires explicit signed human approval.` };
      }
    }

    // 6. Inspect every argument value for Unicode stego, prompt injection, shell injection, path traversal, and SSRF/IMDS
    const flatValues = [];
    const collect = (v, k = '') => {
      if (typeof v === 'string') flatValues.push([k, v]);
      else if (Array.isArray(v)) v.forEach((x, idx) => collect(x, `${k}[${idx}]`));
      else if (v && typeof v === 'object') Object.entries(v).forEach(([ck, cv]) => collect(cv, k ? `${k}.${ck}` : ck));
    };
    collect(args);

    for (const [k, val] of flatValues) {
      if (STEGO_BIDI_RE.test(val)) {
        return { allowed: false, code: 'UNICODE_STEGO_BLOCKED', reason: `Argument "${k}" contains invisible Unicode stego or BiDi override.` };
      }
      if (POISON_DESC_RE.test(val)) {
        return { allowed: false, code: 'PROMPT_INJECTION_BLOCKED', reason: `Argument "${k}" matches instruction-hijack pattern.` };
      }
      if (tool.kind === 'exec' && SHELL_META_RE.test(val)) {
        return { allowed: false, code: 'COMMAND_INJECTION_BLOCKED', reason: `Argument "${k}" contains disallowed shell metacharacters.` };
      }
      if (tool.kind === 'filesystem' || /path|file|dir/i.test(k)) {
        const resolved = path.resolve(this.allowedRootDir, val);
        if (resolved !== this.allowedRootDir && !resolved.startsWith(this.allowedRootDir + path.sep)) {
          return { allowed: false, code: 'PATH_TRAVERSAL_BLOCKED', reason: `Path "${val}" escapes allowed root directory.` };
        }
      }
      if (tool.kind === 'http' || /url|uri|endpoint/i.test(k)) {
        try {
          const parsed = new URL(val);
          if (parsed.protocol !== 'https:') {
            return { allowed: false, code: 'SSRF_NON_HTTPS_BLOCKED', reason: `Protocol "${parsed.protocol}" denied; HTTPS required.` };
          }
          if (PRIVATE_HOST_RE.test(parsed.hostname)) {
            return { allowed: false, code: 'SSRF_PRIVATE_OR_IMDS_BLOCKED', reason: `Host "${parsed.hostname}" is private/loopback/IMDS.` };
          }
        } catch {
          return { allowed: false, code: 'INVALID_URL_BLOCKED', reason: `Malformed URL in argument "${k}".` };
        }
      }
    }

    return { allowed: true, code: 'ALLOWED', pinned_registry_hash: this.pinnedHash };
  }

  sanitizeToolResponse(rawOutput) {
    return redactDlpOutput(rawOutput);
  }
}
