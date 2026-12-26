#!/usr/bin/env node
/**
 * Capability-Based MCP Policy Preflight (reference library, not a runtime proxy)
 * Requires a trusted transport authentication adapter and an independently
 * reviewed registry hash. It does not implement OAuth, network egress, tool
 * execution, or a filesystem sandbox. Decisions must be enforced by a host.
 */

import crypto from 'node:crypto';
import path from 'node:path';
import fs from 'node:fs';
import approval from '../../../mcp/approval.js';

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
  if (!Array.isArray(tools)) throw new Error('INVALID_TOOL_REGISTRY');
  const cloned = tools.map(tool => JSON.parse(approval.canonicalJson(tool)));
  const names = new Set();
  for (const tool of cloned) {
    if (!tool || typeof tool.name !== 'string' || !/^[a-zA-Z0-9_.-]{1,128}$/.test(tool.name) || names.has(tool.name))
      throw new Error('INVALID_OR_DUPLICATE_TOOL');
    names.add(tool.name);
  }
  const canonical = approval.canonicalJson(cloned.sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

export function redactDlpOutput(value) {
  let str = typeof value === 'string' ? value : JSON.stringify(value);
  for (const [re, repl] of DLP_PATTERNS) str = str.replace(re, repl);
  return str;
}

const deny = code => ({ allowed: false, code });
const within = (root, candidate) => candidate === root || candidate.startsWith(root + path.sep);

// Explicitly supported subset for the reference preflight. Reject unsupported
// descriptors rather than interpreting arbitrary schemas incompletely.
function validArguments(schema, args) {
  if (!schema || schema.type !== 'object' || schema.additionalProperties !== false ||
      !schema.properties || typeof schema.properties !== 'object' ||
      !Array.isArray(schema.required) ||
      Object.keys(schema).some(k => !['type', 'properties', 'required', 'additionalProperties'].includes(k))) return false;
  for (const key of schema.required) if (!Object.hasOwn(args, key) || !Object.hasOwn(schema.properties, key)) return false;
  for (const [key, value] of Object.entries(args)) {
    if (!Object.hasOwn(schema.properties, key)) return false;
    const rule = schema.properties[key];
    if (!rule || Object.keys(rule).some(k => !['type', 'enum', 'maxLength'].includes(k))) return false;
    if (rule.type === 'string') {
      if (typeof value !== 'string' || value.length > (rule.maxLength ?? 2048)) return false;
    } else if (rule.type === 'boolean') {
      if (typeof value !== 'boolean') return false;
    } else if (rule.type === 'integer') {
      if (!Number.isSafeInteger(value)) return false;
    } else return false;
    if (rule.enum && (!Array.isArray(rule.enum) || !rule.enum.includes(value))) return false;
  }
  return true;
}

export class McpPolicyProxy {
  #registry = new Map();
  #pinnedHash = null;
  #trustedRegistryHash;
  #resource;
  #issuer;
  #rootDir;
  #hosts;
  #authenticate;
  #approvalConfig;
  #sessionCounts = new Map();
  #maxCalls;
  #maxSessions;

  constructor({
    canonicalResourceUri,
    trustedIssuer,
    trustedRegistryHash,
    allowedRootDir,
    allowedHttpHosts = [],
    tools = [],
    maxCallsPerSession = 20,
    maxSessions = 1000,
    authenticate,
    approvalConfig
  }) {
    this.#resource = canonicalResourceUri;
    this.#issuer = trustedIssuer;
    this.#trustedRegistryHash = trustedRegistryHash;
    this.#rootDir = fs.realpathSync(allowedRootDir || process.cwd());
    this.#hosts = new Set(allowedHttpHosts.map(h => String(h).toLowerCase()));
    this.#authenticate = authenticate;
    this.#approvalConfig = approvalConfig ? Object.freeze({ ...approvalConfig }) : null;
    if (!Number.isSafeInteger(maxCallsPerSession) || maxCallsPerSession < 1 ||
        !Number.isSafeInteger(maxSessions) || maxSessions < 1) throw new Error('INVALID_LIMITS');
    this.#maxCalls = maxCallsPerSession;
    this.#maxSessions = maxSessions;
    this.registerTools(tools);
  }

  get pinnedHash() { return this.#pinnedHash; }
  get externallyPinned() { return !!this.#trustedRegistryHash && this.#pinnedHash === this.#trustedRegistryHash; }

  registerTools(tools) {
    const newHash = computeToolRegistryHash(tools);
    for (const t of tools) {
      const serialized = approval.canonicalJson(t);
      // Heuristics are supplemental, not proof of safe tool behavior.
      if (STEGO_BIDI_RE.test(serialized) || POISON_DESC_RE.test(t.description || '')) {
        throw new Error('BLOCKED_TOOL_POISONING');
      }
    }
    if ((this.#trustedRegistryHash && this.#trustedRegistryHash !== newHash) ||
        (this.#pinnedHash && this.#pinnedHash !== newHash)) throw new Error('BLOCKED_RUG_PULL');
    this.#pinnedHash = newHash;
    // Clone the exact metadata included in the fingerprint. No shared object
    // references or mutable public map remain after registration.
    this.#registry = new Map(tools.map(t => [t.name, JSON.parse(approval.canonicalJson(t))]));
    return newHash;
  }

  evaluateCall({ authToken = null, toolName, args = {}, approvalReceipt = null }) {
    // The adapter belongs to the trusted transport and must independently
    // verify token signature/introspection, issuer, expiry and session context.
    // No caller-provided claim objects, session ID or source-trust flags.
    if (!this.externallyPinned) return deny('TRUSTED_REGISTRY_REQUIRED');
    if (!this.#resource || !this.#issuer || typeof this.#authenticate !== 'function')
      return deny('TRUSTED_AUTH_ADAPTER_REQUIRED');
    if (typeof authToken !== 'string' || !authToken || authToken.length > 8192) return deny('OAUTH_401_REQUIRED');
    let identity;
    try { identity = this.#authenticate(authToken); }
    catch { return deny('OAUTH_401_REQUIRED'); }
    if (!identity || typeof identity !== 'object' || identity.iss !== this.#issuer ||
        typeof identity.sub !== 'string' || !identity.sub || identity.sub.length > 128 ||
        typeof identity.sessionId !== 'string' || !identity.sessionId || identity.sessionId.length > 128 ||
        !['user', 'external_data'].includes(identity.sourceTrust) ||
        !Array.isArray(identity.scopes) || identity.scopes.some(scope => typeof scope !== 'string'))
      return deny('OAUTH_401_REQUIRED');
    if (identity.aud !== this.#resource) return deny('RFC8707_AUDIENCE_MISMATCH');
    if (!Number.isSafeInteger(identity.exp) || identity.exp <= Date.now()) return deny('OAUTH_TOKEN_EXPIRED');
    if (identity.passthrough !== false) return deny('TOKEN_PASSTHROUGH_BLOCKED');

    const sessionKey = approval.canonicalJson([identity.sub, identity.sessionId]);
    const now = Date.now();
    // Reclaim expired authenticated session records without evicting live counters.
    for (const [key, record] of this.#sessionCounts) {
      if (record.expiresAt <= now) this.#sessionCounts.delete(key);
    }
    const prior = this.#sessionCounts.get(sessionKey);
    const count = prior?.count ?? 0;
    if (count >= this.#maxCalls) return deny('CIRCUIT_BREAKER_TRIPPED');
    if (!prior && this.#sessionCounts.size >= this.#maxSessions) return deny('SESSION_CAPACITY_REACHED');
    this.#sessionCounts.set(sessionKey, { count: count + 1, expiresAt: Math.max(prior?.expiresAt ?? 0, identity.exp) });

    const tool = this.#registry.get(toolName);
    if (!tool) return deny('UNKNOWN_TOOL');
    if (typeof tool.requiredScope !== 'string' || !tool.requiredScope || tool.requiredScope.length > 128)
      return deny('TOOL_SCOPE_REQUIRED');
    if (!identity.scopes.includes(tool.requiredScope)) return deny('INSUFFICIENT_SCOPE');

    if (identity.sourceTrust !== 'user' && (tool.mutating || tool.privileged)) return deny('INSTRUCTION_HIERARCHY_BLOCK');
    if (!args || typeof args !== 'object' || Array.isArray(args)) return deny('INVALID_ARGUMENTS');
    try {
      if (approval.canonicalJson(args).length > 16_384) return deny('INVALID_ARGUMENTS');
    } catch { return deny('INVALID_ARGUMENTS'); }

    if (!validArguments(tool.inputSchema, args)) return deny('INVALID_TOOL_ARGUMENTS');

    const flatValues = [];
    const collect = (v, k = '') => {
      if (typeof v === 'string') flatValues.push([k, v]);
      else if (Array.isArray(v)) v.forEach((x, idx) => collect(x, `${k}[${idx}]`));
      else if (v && typeof v === 'object') Object.entries(v).forEach(([ck, cv]) => collect(cv, k ? `${k}.${ck}` : ck));
    };
    collect(args);
    for (const [k, val] of flatValues) {
      if (STEGO_BIDI_RE.test(val)) return deny('UNICODE_STEGO_BLOCKED');
      if (POISON_DESC_RE.test(val)) return deny('PROMPT_INJECTION_BLOCKED');
      if (tool.kind === 'exec' && (SHELL_META_RE.test(val) || !/^[A-Za-z0-9][A-Za-z0-9_./-]{0,127}$/.test(val)))
        return deny('COMMAND_INJECTION_BLOCKED');
      if (tool.kind === 'filesystem' || /path|file|dir/i.test(k)) {
        const candidate = path.resolve(this.#rootDir, val);
        if (!within(this.#rootDir, candidate)) return deny('PATH_TRAVERSAL_BLOCKED');
        // Preflight existing resolved paths only; host sandbox must protect
        // against races and paths introduced after this check.
        try {
          if (!within(this.#rootDir, fs.realpathSync(candidate))) return deny('PATH_TRAVERSAL_BLOCKED');
        } catch { return deny('PATH_UNAVAILABLE'); }
      }
      if (tool.kind === 'http' || /url|uri|endpoint/i.test(k)) {
        let parsed;
        try { parsed = new URL(val); }
        catch { return deny('INVALID_URL_BLOCKED'); }
        if (parsed.protocol !== 'https:') return deny('SSRF_NON_HTTPS_BLOCKED');
        if (PRIVATE_HOST_RE.test(parsed.hostname)) return deny('SSRF_PRIVATE_OR_IMDS_BLOCKED');
        if (parsed.username || parsed.password || parsed.port || !this.#hosts.has(parsed.hostname)) return deny('HTTP_HOST_NOT_ALLOWED');
        // Explicit host match is not DNS or redirect enforcement. No HTTP is
        // sent here; a host must independently pin destinations and restrict egress.
      }
    }

    if (tool.mutating || tool.privileged) {
      if (!approvalReceipt) return deny('HITL_APPROVAL_REQUIRED');
      const result = approval.verifyAndConsumeReceipt(approvalReceipt, {
        action: 'mcp-tool-call',
        request: { session_id: identity.sessionId, tool_name: toolName, args, registry_hash: this.#pinnedHash }
      }, { ...this.#approvalConfig, subject: identity.sub, audience: this.#resource });
      if (!result.allowed) return deny(result.code);
    }

    return { allowed: true, code: 'ALLOWED', pinned_registry_hash: this.#pinnedHash, decision_type: 'PREFLIGHT_ONLY' };
  }

  sanitizeToolResponse(rawOutput, { disclosureApproved = false } = {}) {
    // Only a trusted host may classify and approve disclosure to the actual recipient.
    // Pattern redaction is defense in depth, not a classification or authorization mechanism.
    if (disclosureApproved !== true) return '[OUTPUT WITHHELD: DISCLOSURE NOT APPROVED]';
    return redactDlpOutput(rawOutput);
  }
}
