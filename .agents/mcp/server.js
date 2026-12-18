#!/usr/bin/env node
/**
 * DevSecOps Knowledge Base & Purple Team MCP Server
 * Exposes threat intelligence, 36 vulnerability classes (Web/API/Auth/Cloud-IaC/Container/K8s L1-L7/Supply-Chain/AI/MCP),
 * 7-Question evidence triage, externally signed plan approvals, incident response playbooks,
 * detection engineering (Sigma), skill approval gates, and CI/CD automation.
 */

const fs = require('fs');
const path = require('path');
const readline = require('readline');
const { PLAN_AUDIENCE, FINDING_ID, validLoopbackUrl, verifyAndConsumeReceipt } = require('./approval.js');

const AGENTS_DIR = fs.realpathSync(path.resolve(__dirname, '..'));

// Trusted launcher inputs. Never populate these from an agent/tool call.
const approvalConfig = Object.freeze({
  publicKey: process.env.DEVSECOPS_APPROVAL_PUBLIC_KEY,
  subject: process.env.DEVSECOPS_APPROVAL_SUBJECT,
  audience: PLAN_AUDIENCE,
  ledgerDir: process.env.DEVSECOPS_APPROVAL_LEDGER_DIR
});
const isPlainObject = value => value && typeof value === 'object' && !Array.isArray(value);
const boundedText = (value, min = 1, max = 8000) =>
  typeof value === 'string' && value.trim().length >= min && value.length <= max;

// Cache knowledge base files
function readFileSafe(filePath) {
  try {
    const candidate = path.resolve(filePath);
    const resolved = fs.realpathSync(candidate);
    const info = fs.lstatSync(candidate);
    if (resolved !== candidate || !resolved.startsWith(AGENTS_DIR + path.sep) ||
        !info.isFile() || info.isSymbolicLink() || info.size > 1024 * 1024) return '';
    return fs.readFileSync(resolved, 'utf8');
  } catch (err) {
    return '';
  }
}

// Map of vulnerability classes
const VULN_CLASSES = [
  { id: 'sqli', number: '01', name: 'SQL Injection (SQLi)', cwe: 'CWE-89', attack: 'T1190', category: 'Injection & Execution' },
  { id: 'nosqli', number: '02', name: 'NoSQL Injection (NoSQLi)', cwe: 'CWE-943', attack: 'T1190', category: 'Injection & Execution' },
  { id: 'command_injection', number: '03', name: 'OS Command Injection', cwe: 'CWE-78', attack: 'T1059', category: 'Injection & Execution' },
  { id: 'ssti', number: '04', name: 'Server-Side Template Injection (SSTI)', cwe: 'CWE-1336', attack: 'T1190', category: 'Injection & Execution' },
  { id: 'deserialization', number: '05', name: 'Insecure Deserialization', cwe: 'CWE-502', attack: 'T1190', category: 'Injection & Execution' },
  { id: 'idor', number: '06', name: 'Insecure Direct Object Reference (IDOR / BOLA)', cwe: 'CWE-639', attack: 'T1078', category: 'Access Control & Auth' },
  { id: 'broken_auth', number: '07', name: 'Broken Authentication & Session Hijacking', cwe: 'CWE-287', attack: 'T1078', category: 'Access Control & Auth' },
  { id: 'oauth', number: '08', name: 'OAuth 2.0 / OIDC Implementation Flaws', cwe: 'CWE-287', attack: 'T1556', category: 'Access Control & Auth' },
  { id: 'jwt', number: '09', name: 'JSON Web Token (JWT) Misconfigurations', cwe: 'CWE-347', attack: 'T1556', category: 'Access Control & Auth' },
  { id: 'mass_assignment', number: '10', name: 'Mass Assignment / Broken Property Auth (BOPLA)', cwe: 'CWE-915', attack: 'T1078', category: 'Access Control & Auth' },
  { id: 'ssrf', number: '11', name: 'Server-Side Request Forgery (SSRF)', cwe: 'CWE-918', attack: 'T1071', category: 'Network & Boundary' },
  { id: 'path_traversal', number: '12', name: 'Path Traversal / Local File Inclusion (LFI)', cwe: 'CWE-22', attack: 'T1083', category: 'Network & Boundary' },
  { id: 'open_redirect', number: '13', name: 'Open Redirect & Host Header Injection', cwe: 'CWE-601', attack: 'T1566', category: 'Network & Boundary' },
  { id: 'cors', number: '14', name: 'CORS Misconfiguration', cwe: 'CWE-942', attack: 'T1189', category: 'Network & Boundary' },
  { id: 'xss', number: '15', name: 'Cross-Site Scripting (XSS - Stored / Reflected / DOM)', cwe: 'CWE-79', attack: 'T1189', category: 'Client & Dataflow' },
  { id: 'csrf', number: '16', name: 'Cross-Site Request Forgery (CSRF)', cwe: 'CWE-352', attack: 'T1189', category: 'Client & Dataflow' },
  { id: 'race_condition', number: '17', name: 'Race Conditions & Concurrency (TOCTOU)', cwe: 'CWE-362', attack: 'T1068', category: 'Application Logic' },
  { id: 'graphql', number: '18', name: 'GraphQL Introspection, Batching & Depth Abuse', cwe: 'CWE-770', attack: 'T1499', category: 'API & Application Logic' },
  { id: 'hardcoded_secrets', number: '19', name: 'Hardcoded Secrets, Tokens & PII Exposure', cwe: 'CWE-798', attack: 'T1552', category: 'Data & Supply Chain' },
  { id: 'cicd_injection', number: '20', name: 'CI/CD Pipeline Injection & Runner Poisoning', cwe: 'CWE-78', attack: 'T1195', category: 'Supply Chain & Infrastructure' },
  { id: 'xxe', number: '21', name: 'XML External Entity (XXE) Injection', cwe: 'CWE-611', attack: 'T1190', category: 'Injection & Execution' },
  { id: 'container_escape', number: '22', name: 'Container Privilege Escalation & Escape (Root / Privileged / hostPath)', cwe: 'CWE-250', attack: 'T1611', category: 'Container & Kubernetes' },
  { id: 'k8s_rbac_priv_esc', number: '23', name: 'Kubernetes RBAC Over-Privilege & ServiceAccount Token Abuse', cwe: 'CWE-269', attack: 'T1078', category: 'Container & Kubernetes' },
  { id: 'supply_chain_cicd', number: '24', name: 'Unpinned CI/CD Actions, Mutable Image Tags & Missing SBOM/Provenance', cwe: 'CWE-829', attack: 'T1195.002', category: 'Supply Chain & Infrastructure' },
  { id: 'k8s_network_exposure', number: '25', name: 'Missing Kubernetes NetworkPolicy & Cloud IMDS Lateral Access', cwe: 'CWE-284', attack: 'T1552.005', category: 'Container & Kubernetes' },
  { id: 'host_credential_tampering', number: '26', name: 'Host / Database-Level Credential Row Tampering', cwe: 'CWE-345', attack: 'T1098', category: 'Access Control & Auth' },
  { id: 'k8s_admission_control_bypass', number: '27', name: 'Missing Kubernetes Admission Policy & Retired Ingress-NGINX Exposure', cwe: 'CWE-693', attack: 'T1610', category: 'Container & Kubernetes' },
  { id: 'k8s_control_plane_misconfig', number: '28', name: 'Kubernetes Control Plane, Kubelet & etcd Encryption Misconfiguration', cwe: 'CWE-311', attack: 'T1552', category: 'Container & Kubernetes' },
  { id: 'ai_agent_sandbox_escape', number: '29', name: 'AI / LLM Agent Sandbox Escape & Unsafe Model Deserialization', cwe: 'CWE-502', attack: 'AML.T0048', category: 'AI & Container Isolation' },
  { id: 'llm_prompt_injection', number: '30', name: 'LLM Prompt Injection, Indirect RAG Poisoning & Unicode Stego', cwe: 'CWE-74', attack: 'AML.T0051', category: 'AI & Container Isolation' },
  { id: 'mcp_tool_abuse', number: '31', name: 'MCP Server Tool-Calling Command Injection & Path Traversal', cwe: 'CWE-78', attack: 'AML.T0048', category: 'AI & Container Isolation' },
  { id: 'dependency_lifecycle_hook', number: '32', name: 'Malicious Dependency Lifecycle Hooks & Lockfile Tampering', cwe: 'CWE-829', attack: 'T1195.002', category: 'Supply Chain & Infrastructure' },
  { id: 'mcp_tool_poisoning_oauth', number: '33', name: 'MCP Tool Description Poisoning, Rug Pulls & Missing OAuth 2.1 / RFC 8707', cwe: 'CWE-74', attack: 'AML.T0051', category: 'AI & Container Isolation' },
  { id: 'cloud_iac_iam_escalation', number: '34', name: 'Cloud & Terraform IaC IAM Escalation, Public Storage & IMDSv1 Exposure', cwe: 'CWE-269', attack: 'T1078', category: 'Cloud & Edge IaC' },
  { id: 'cloudflare_worker_misconfig', number: '35', name: 'Cloudflare Workers & Edge Configuration Hardening Gaps (wrangler.jsonc)', cwe: 'CWE-798', attack: 'T1552.001', category: 'Cloud & Edge IaC' },
  { id: 'agentic_confused_deputy', number: '36', name: 'Agentic Confused Deputy, Token Passthrough & Instruction Hierarchy Bypass', cwe: 'CWE-441', attack: 'AML.T0051', category: 'AI & Container Isolation' }
];

// Map of Incident Playbooks
const INCIDENT_PLAYBOOKS = [
  { id: 'phishing', file: 'playbook-phishing-response.md', title: 'Phishing / Suspicious Email' },
  { id: 'ransomware', file: 'playbook-ransomware-response.md', title: 'Ransomware / Mass Encryption Event' },
  { id: 'ad_compromise', file: 'playbook-ad-compromise-response.md', title: 'Active Directory Compromise / Credential Theft' },
  { id: 'c2_beacon', file: 'playbook-c2-beacon-response.md', title: 'Command-and-Control (C2) Beacon Detected' },
  { id: 'cloud_credential', file: 'playbook-cloud-credential-compromise.md', title: 'Cloud Account / API Credential Compromise' },
  { id: 'web_app_exploitation', file: 'playbook-web-app-exploitation.md', title: 'Web Application Exploitation (SQLi / RCE / Webshell)' },
  { id: 'container_k8s', file: 'playbook-container-kubernetes-compromise.md', title: 'Container / Kubernetes Compromise' }
];

// Helper to extract a section from the matrix
function extractVulnFromMatrix(vulnNumber) {
  const matrixPath = path.join(AGENTS_DIR, 'purple-team-vuln-class-matrix.md');
  const content = readFileSafe(matrixPath);
  if (!content) return null;

  const headerRegex = new RegExp(`## ${vulnNumber}\\.[\\s\\S]*?(?=\\n## \\d{2}\\. |\\n---?\\s*$|$)`, 'i');
  const match = content.match(headerRegex);
  return match ? match[0].trim() : null;
}

// Tools definitions
const TOOLS = [
  {
    name: 'list_vulnerability_classes',
    description: 'Lists all 36 application, API, cloud/edge IaC, container/Kubernetes (L1-L7), supply-chain, and AI/MCP vulnerability classes covered in the DevSecOps & Purple Team matrix, with CWE and MITRE ATT&CK/ATLAS mappings.',
    inputSchema: {
      type: 'object',
      properties: {
        category: {
          type: 'string',
          description: 'Optional filter by category (e.g. "Injection & Execution", "Access Control & Auth", "Network & Boundary", "Client & Dataflow", "Application Logic", "Data & Supply Chain", "Supply Chain & Infrastructure", "Container & Kubernetes", "Cloud & Edge IaC", "AI & Container Isolation")'
        }
      }
    }
  },
  {
    name: 'lookup_vulnerability_class',
    description: 'Retrieves comprehensive deep-dive details for a specific vulnerability class from the purple team matrix: CWE, MITRE ATT&CK, mechanics, Semgrep SAST rule, benign DAST probe, 7-Question Gate checklist, Sigma detection rule, and root-cause remediation.',
    inputSchema: {
      type: 'object',
      properties: {
        vuln_name: {
          type: 'string',
          description: 'Identifier, name, or number of the vulnerability class (e.g., "sqli", "idor", "ssrf", "container_escape", "k8s_rbac_priv_esc", "supply_chain_cicd", "k8s_network_exposure", "host_credential_tampering", "k8s_admission_control_bypass", "k8s_control_plane_misconfig", "ai_agent_sandbox_escape", "llm_prompt_injection", "mcp_tool_abuse", "dependency_lifecycle_hook", "mcp_tool_poisoning_oauth", "cloud_iac_iam_escalation", "cloudflare_worker_misconfig", "agentic_confused_deputy", or "01".."36")'
        }
      },
      required: ['vuln_name']
    }
  },
  {
    name: 'evaluate_7_question_gate',
    description: 'Checks whether a proposed finding has all seven evidence fields for independent review. Input claims are not verified and never confer authorization or create a blocking pipeline finding.',
    inputSchema: {
      type: 'object',
      properties: {
        finding_id: {
          type: 'string',
          description: 'Unique finding ID (e.g. "FINDING-2026-001")'
        },
        vuln_class: {
          type: 'string',
          description: 'The vulnerability class identifier (e.g. "sqli", "idor", "ssrf", etc.)'
        },
        source_to_sink_evidence: {
          type: 'string',
          description: 'Trace showing how user-controlled input reaches the sensitive sink without neutralization'
        },
        access_prerequisites: {
          type: 'string',
          enum: ['unauthenticated', 'standard_user', 'admin', 'internal_network', 'physical'],
          description: 'Access tier required to reach the vulnerable flow'
        },
        business_impact: {
          type: 'string',
          description: 'Demonstrable impact on Confidentiality, Integrity, or Availability'
        },
        is_unique: {
          type: 'boolean',
          description: 'Whether this finding represents an independent root cause rather than a duplicate symptom of shared middleware'
        },
        is_in_scope: {
          type: 'boolean',
          description: 'Whether the affected asset is verified within the authorized first-party target boundary'
        },
        empirical_repro_steps: {
          type: 'string',
          description: 'Concrete, reproducible proof or benign staging request sequence demonstrating differential behavior'
        },
        deterministic_repro_steps: {
          type: 'string',
          description: 'Backward-compatible alias for empirical_repro_steps'
        },
        severity: { type: 'string', enum: ['Critical', 'High', 'Medium', 'Low', 'Informational'], description: 'Proposed severity for human review' },
        target_endpoint: {
          type: 'string',
          description: 'The affected file, route, or endpoint (e.g. "/api/orders/:id", "backend/routes/auth.js")'
        }
      },
      required: ['finding_id', 'vuln_class', 'source_to_sink_evidence', 'access_prerequisites', 'business_impact', 'is_unique', 'is_in_scope', 'target_endpoint', 'severity']
    }
  },
  {
    name: 'list_incident_playbooks',
    description: 'Lists all available incident response playbooks with their trigger conditions and assigned roles.',
    inputSchema: {
      type: 'object',
      properties: {}
    }
  },
  {
    name: 'get_incident_playbook',
    description: 'Retrieves the complete step-by-step incident response playbook (Detect -> Analyze -> Contain -> Eradicate -> Recover -> Post-incident) for a specific security incident type.',
    inputSchema: {
      type: 'object',
      properties: {
        incident_type: {
          type: 'string',
          enum: ['phishing', 'ransomware', 'ad_compromise', 'c2_beacon', 'cloud_credential', 'web_app_exploitation', 'container_k8s'],
          description: 'The incident type identifier'
        }
      },
      required: ['incident_type']
    }
  },
  {
    name: 'get_detection_rule',
    description: 'Retrieves illustrative Sigma-formatted detection engineering rules for high-frequency attack techniques (LSASS memory access, Kerberoasting, Web app attacks, Cloud metadata exfiltration, CI/CD runner poisoning).',
    inputSchema: {
      type: 'object',
      properties: {
        technique: {
          type: 'string',
          description: 'Technique keyword or ID (e.g. "lsass", "kerberoasting", "sqli", "ssrf", "cicd", "mimikatz")'
        }
      },
      required: ['technique']
    }
  },
  {
    name: 'search_security_kb',
    description: 'Performs full-text keyword search across all DevSecOps and threat intelligence files in the knowledge base, returning relevant snippets and file citations.',
    inputSchema: {
      type: 'object',
      properties: {
        query: {
          type: 'string',
          description: 'Search keyword, technique, tool name, or CVE/CWE reference'
        },
        max_results: {
          type: 'number',
          description: 'Maximum number of matches to return (default: 5)'
        }
      },
      required: ['query']
    }
  },
  {
    name: 'get_pipeline_automation',
    description: 'Retrieves CI/CD, SAST rulepack, MCP policy proxy, and K8s hardening automation templates (8 assets).',
    inputSchema: {
      type: 'object',
      properties: {
        asset: {
          type: 'string',
          enum: ['github_actions_workflow', 'sarif_triage_script', 'manifest_contract', 'k8s_hardened_baseline', 'supply_chain_gate_ci', 'semgrep_enterprise_pack', 'reusable_paved_road_ci', 'mcp_policy_proxy'],
          description: 'Which pipeline, SAST rulepack, MCP proxy, or hardening asset to retrieve'
        }
      },
      required: ['asset']
    }
  },
  {
    name: 'get_wsl_validation_probe',
    description: 'Legacy tool name: returns a read-only local lab validation review plan, never a command or network request. Requires a single-use external operator-signed receipt for the exact request.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        approval_receipt: { type: 'object', description: 'Externally signed approval receipt, not issued by MCP' },
        finding_id: { type: 'string', description: 'Finding identifier' },
        vuln_class: { type: 'string', description: 'Exact ID returned by list_vulnerability_classes' },
        target_url: { type: 'string', description: 'Canonical literal loopback HTTP(S) lab URL without query, fragment or credentials' }
      },
      required: ['approval_receipt', 'finding_id', 'vuln_class', 'target_url']
    }
  },
  {
    name: 'list_available_skills',
    description: 'Lists all available purple-team and audit skills in the suite with their scope and purpose. Use this before proposing a skill to the user.',
    inputSchema: {
      type: 'object',
      properties: {}
    }
  },
  {
    name: 'explain_and_request_skill_approval',
    description: 'Generates a structured Skill Transparency Brief and Developer Approval Gate prompt. The assistant MUST call this tool and present its output to the developer/user to request explicit approval before activating or executing any skill.',
    inputSchema: {
      type: 'object',
      properties: {
        skill_name: {
          type: 'string',
          description: 'Name of the skill to be activated (e.g. "bug-hunting-recon-surface", "vuln-hunting-injection-rce", "vuln-hunting-auth-access-control", "vuln-hunting-network-ssrf-logic", "bug-bounty-validator-gate", "threat-intel-skills-distiller", "incident-response-playbooks")'
        },
        target_scope: {
          type: 'string',
          description: 'The specific directory, file, endpoint, or architecture component that will be inspected'
        },
        reasoning: {
          type: 'string',
          description: 'Clear developer-friendly explanation of why this specific skill is needed at this phase'
        },
        planned_actions: {
          type: 'string',
          description: 'Summary of checks, static AST queries, or non-destructive DAST verification probes that will be run'
        }
      },
      required: ['skill_name', 'target_scope', 'reasoning', 'planned_actions']
    }
  }
];

// Tool Handlers
function handleToolCall(name, args) {
  if (typeof name !== 'string' || !isPlainObject(args)) return { error: 'Invalid tool request.', code: 'INVALID_ARGUMENTS' };
  switch (name) {
    case 'list_vulnerability_classes': {
      let list = VULN_CLASSES;
      if (args.category) {
        list = list.filter(v => v.category.toLowerCase().includes(args.category.toLowerCase()));
      }
      return {
        total_count: list.length,
        classes: list
      };
    }

    case 'lookup_vulnerability_class': {
      const term = String(args.vuln_name).trim().toLowerCase();
      const item = VULN_CLASSES.find(v =>
        v.id === term ||
        v.number === term ||
        v.number === term.padStart(2, '0') ||
        v.name.toLowerCase().includes(term) ||
        v.cwe.toLowerCase() === term
      );

      if (!item) {
        return {
          error: `Vulnerability class '${args.vuln_name}' not found. Use list_vulnerability_classes to see all supported classes.`
        };
      }

      const rawDetails = extractVulnFromMatrix(item.number);
      return {
        id: item.id,
        number: item.number,
        name: item.name,
        cwe: item.cwe,
        mitre_attack: item.attack,
        category: item.category,
        details: rawDetails || 'Details not found in matrix.'
      };
    }

    case 'evaluate_7_question_gate': {
      if (!isPlainObject(args)) return { error: 'Expected an object.', code: 'INVALID_ARGUMENTS' };
      const { finding_id, vuln_class, source_to_sink_evidence, access_prerequisites,
        business_impact, is_unique, is_in_scope, empirical_repro_steps,
        deterministic_repro_steps, target_endpoint, severity } = args;
      const matchedVuln = VULN_CLASSES.find(v => v.id === vuln_class);
      if (typeof finding_id !== 'string' || !FINDING_ID.test(finding_id) ||
          !matchedVuln || !boundedText(target_endpoint, 1, 2048)) {
        return { error: 'Expected a valid finding ID, exact known class and target.', code: 'INVALID_ARGUMENTS' };
      }
      const repro = empirical_repro_steps || deterministic_repro_steps;
      const fields = {
        q1_direct_exploitability: boundedText(source_to_sink_evidence, 21),
        q2_access_prerequisites: ['unauthenticated', 'standard_user', 'admin', 'internal_network', 'physical'].includes(access_prerequisites),
        q3_demonstrable_business_impact: boundedText(business_impact, 11),
        q4_novelty_and_deduplication: is_unique === true,
        q5_scope_verification: is_in_scope === true,
        q6_empirical_reproducibility: boundedText(repro, 16),
        q7_severity_classification: ['Critical', 'High', 'Medium', 'Low', 'Informational'].includes(severity)
      };
      const complete = Object.values(fields).every(Boolean);
      return {
        finding_id,
        status: complete ? 'READY_FOR_HUMAN_REVIEW' : 'HYPOTHESIS',
        evidence_verified: false,
        authorization_granted: false,
        approval_token: null,
        approval_status: 'EXTERNAL_AUTHORIZATION_REQUIRED',
        gate_evaluation: Object.fromEntries(Object.entries(fields).map(([k, value]) =>
          [k, value ? 'CLAIM_PRESENT_UNVERIFIED' : 'MISSING_OR_INCOMPLETE'])),
        proposed_severity: fields.q7_severity_classification ? severity : null,
        review_guidance: 'Verify evidence independently, including scope, observed results and realistic severity. A complete form is not proof; missing evidence is not proof of safety.',
        dual_sided_outputs: {
          developer_remediation_spec: {
            endpoint: target_endpoint, cwe: matchedVuln.cwe,
            action_required: 'Review the root cause and propose a regression test with synthetic data.'
          },
          blue_team_detection_spec: {
            mitre_attack: matchedVuln.attack,
            sigma_rule_action: 'Review suitable detection coverage and verify against labelled telemetry.'
          }
        },
        pipeline_manifest_contract: null,
        pipeline_manifest_guidance: 'Only an independently reviewed finding may enter the blocking or dismissed manifest.'
      };
    }

    case 'list_incident_playbooks': {
      return {
        total_playbooks: INCIDENT_PLAYBOOKS.length,
        playbooks: INCIDENT_PLAYBOOKS.map(p => ({
          id: p.id,
          title: p.title,
          file: p.file
        }))
      };
    }

    case 'get_incident_playbook': {
      const pb = INCIDENT_PLAYBOOKS.find(p => p.id === args.incident_type);
      if (!pb) {
        return { error: `Playbook '${args.incident_type}' not found.` };
      }
      const filePath = path.join(AGENTS_DIR, pb.file);
      const content = readFileSafe(filePath);
      return {
        id: pb.id,
        title: pb.title,
        content: content || 'Playbook file is empty or missing.'
      };
    }

    case 'get_detection_rule': {
      const term = args.technique.toLowerCase();
      const rulesPath = path.join(AGENTS_DIR, 'detection-rules-starter-reference.md');
      const kaliPath = path.join(AGENTS_DIR, 'kali-tools-defense-encyclopedia.md');
      const agenticPath = path.join(AGENTS_DIR, 'agentic-bug-hunter-defense.md');
      const content = [readFileSafe(rulesPath), readFileSafe(kaliPath), readFileSafe(agenticPath)].filter(Boolean).join('\n\n---\n\n');
      if (!content) return { error: 'Detection rules file not found.' };

      const sections = content.split(/\n(?=## \d+\. )/);
      const matches = sections.filter(sec => sec.toLowerCase().includes(term));

      if (matches.length === 0) {
        return {
          error: `No detection rules matching '${args.technique}' found.`,
          available_sections: sections.map(s => {
            const h = s.match(/## \d+\. ([^\n]+)/);
            return h ? h[1] : null;
          }).filter(Boolean)
        };
      }

      return {
        matches_found: matches.length,
        rules: matches.map(m => m.trim())
      };
    }

    case 'search_security_kb': {
      if (!boundedText(args.query, 1, 256) || (args.max_results !== undefined &&
          (!Number.isSafeInteger(args.max_results) || args.max_results < 1 || args.max_results > 20))) {
        return { error: 'Invalid search query or result limit.', code: 'INVALID_ARGUMENTS' };
      }
      const q = args.query.toLowerCase();
      const maxResults = args.max_results || 5;
      const files = fs.readdirSync(AGENTS_DIR).filter(f => f.endsWith('.md'));
      const results = [];

      for (const file of files) {
        const fullPath = path.join(AGENTS_DIR, file);
        const text = readFileSafe(fullPath);
        if (!text) continue;

        const lines = text.split('\n');
        for (let i = 0; i < lines.length; i++) {
          if (lines[i].toLowerCase().includes(q)) {
            const start = Math.max(0, i - 2);
            const end = Math.min(lines.length - 1, i + 3);
            const snippet = lines.slice(start, end + 1).join('\n');
            results.push({
              file,
              line: i + 1,
              snippet
            });
            if (results.length >= maxResults) break;
          }
        }
        if (results.length >= maxResults) break;
      }

      return {
        query: args.query,
        count: results.length,
        results
      };
    }

    case 'get_pipeline_automation': {
      const pipePath = path.join(AGENTS_DIR, 'devsecops-pipeline-automation.md');
      const content = readFileSafe(pipePath);
      if (!content) return { error: 'Pipeline automation file not found.' };

      if (args.asset === 'github_actions_workflow') {
        const wfMatch = content.match(/```yaml\s*name: DevSecOps Purple Pipeline[\s\S]*?```/);
        return {
          asset: 'github_actions_workflow',
          content: wfMatch ? wfMatch[0] : 'Workflow YAML not extracted.'
        };
      } else if (args.asset === 'sarif_triage_script') {
        const scriptMatch = content.match(/```python[\s\S]*?def evaluate_(?:finding|7_question_gate)[\s\S]*?```/);
        return {
          asset: 'sarif_triage_script',
          content: scriptMatch ? scriptMatch[0] : 'Python script not extracted.'
        };
      } else if (args.asset === 'manifest_contract') {
        const manifestMatch = content.match(/## [34]\. Finding Manifest Schema[\s\S]*?(?=\n## \d+\.|$)/);
        return {
          asset: 'manifest_contract',
          content: manifestMatch ? manifestMatch[0].trim() : 'Manifest schema not extracted.'
        };
      } else if (args.asset === 'k8s_hardened_baseline') {
        const refPath = path.join(AGENTS_DIR, 'skills', 'container-k8s-hardening', 'references', '02-k8s-runtime-network-rbac.md');
        const refContent = readFileSafe(refPath);
        return {
          asset: 'k8s_hardened_baseline',
          content: refContent || 'K8s hardened baseline reference not found.'
        };
      } else if (args.asset === 'supply_chain_gate_ci') {
        const refPath = path.join(AGENTS_DIR, 'skills', 'container-k8s-hardening', 'references', '01-supply-chain-cicd-images.md');
        const refContent = readFileSafe(refPath);
        return {
          asset: 'supply_chain_gate_ci',
          content: refContent || 'Supply chain CI gate reference not found.'
        };
      } else if (args.asset === 'semgrep_enterprise_pack') {
        const refPath = path.join(AGENTS_DIR, 'skills', 'appsec-sast-semgrep-orchestrator', 'rules', 'devsecops-enterprise-pack.yaml');
        const refContent = readFileSafe(refPath);
        return {
          asset: 'semgrep_enterprise_pack',
          content: refContent || 'Semgrep enterprise rulepack not found.'
        };
      } else if (args.asset === 'reusable_paved_road_ci') {
        const refPath = path.join(AGENTS_DIR, 'skills', 'cloud-iac-iam-hardening', 'assets', 'reusable-devsecops-paved-road.yml');
        const refContent = readFileSafe(refPath);
        return {
          asset: 'reusable_paved_road_ci',
          content: refContent || 'Reusable paved-road CI workflow not found.'
        };
      } else if (args.asset === 'mcp_policy_proxy') {
        const refPath = path.join(AGENTS_DIR, 'skills', 'ai-llm-redteam-and-mcp-proxy', 'assets', 'mcp-policy-proxy.mjs');
        const refContent = readFileSafe(refPath);
        return {
          asset: 'mcp_policy_proxy',
          content: refContent || 'MCP policy proxy asset not found.'
        };
      }

      return { error: `Asset '${args.asset}' not recognized.` };
    }

    case 'get_wsl_validation_probe': {
      const allowedFields = ['approval_receipt', 'finding_id', 'vuln_class', 'target_url'];
      if (!isPlainObject(args) || Object.keys(args).some(key => !allowedFields.includes(key)) ||
          typeof args.finding_id !== 'string' || !FINDING_ID.test(args.finding_id) ||
          !VULN_CLASSES.some(v => v.id === args.vuln_class)) {
        return { error: 'Invalid plan request; executable options and legacy tokens are not accepted.', code: 'INVALID_ARGUMENTS' };
      }
      if (!validLoopbackUrl(args.target_url)) {
        return { error: 'Only canonical literal loopback lab URLs are supported.', code: 'TARGET_HOST_NOT_ALLOWED' };
      }
      const request = { finding_id: args.finding_id, vuln_class: args.vuln_class, target_url: args.target_url };
      const approval = verifyAndConsumeReceipt(args.approval_receipt,
        { action: 'validation-plan', request }, approvalConfig);
      if (!approval.allowed) return { error: 'Independent operator approval is required for this plan.', code: approval.code };

      return {
        status: 'PLAN_APPROVED_NOT_EXECUTED',
        request_digest: approval.request_digest,
        approval_id: approval.nonce,
        validation_plan: {
          ...request,
          kind: 'manual_local_lab_review',
          steps: [
            'Confirm the lab uses synthetic data, explicit owner authorization and isolation.',
            'Review the candidate finding and construct an appropriate regression test in the approved lab.',
            'Compare expected and observed behavior before and after remediation; preserve redacted evidence.',
            'Review detection coverage and classify the finding independently.'
          ]
        },
        execution_authorized: false,
        executed: false
      };
    }

    case 'list_available_skills': {
      const skillsDir = path.join(AGENTS_DIR, 'skills');
      let items = [];
      try {
        items = fs.readdirSync(skillsDir, { withFileTypes: true })
          .filter(d => d.isDirectory())
          .map(d => {
            const skillFile = path.join(skillsDir, d.name, 'SKILL.md');
            const content = readFileSafe(skillFile);
            const descMatch = content.match(/description:\s*>?-?\s*([^\n]+(?:\n\s+[^\n]+)*)/);
            const desc = descMatch ? descMatch[1].replace(/\s+/g, ' ').trim() : 'Skill for DevSecOps operations.';
            return {
              name: d.name,
              description: desc,
              path: `.agents/skills/${d.name}/SKILL.md`
            };
          });
      } catch (err) {
        return { error: 'Failed to read skills directory: ' + err.message };
      }
      return {
        total_skills: items.length,
        skills: items,
        mandatory_policy: 'Before activating or executing any skill, the assistant MUST explain the plan to the developer and receive explicit approval.'
      };
    }

    case 'explain_and_request_skill_approval': {
      const { skill_name, target_scope, reasoning, planned_actions } = args;
      if (typeof skill_name !== 'string' || !/^[a-z0-9-]{1,80}$/.test(skill_name) ||
          ![target_scope, reasoning, planned_actions].every(v => boundedText(v, 1, 2048))) {
        return { error: 'Invalid skill proposal.', code: 'INVALID_ARGUMENTS' };
      }
      const cleanSkill = skill_name;
      const skillsRoot = path.join(AGENTS_DIR, 'skills');
      const skillPath = path.join(skillsRoot, cleanSkill, 'SKILL.md');
      // Only an existing regular file in a real skill directory may be read.
      try {
        const root = fs.realpathSync(skillsRoot);
        const dir = fs.lstatSync(path.join(root, cleanSkill));
        const file = fs.lstatSync(skillPath);
        if (!dir.isDirectory() || dir.isSymbolicLink() || !file.isFile() || file.isSymbolicLink() ||
            fs.realpathSync(skillPath) !== path.join(root, cleanSkill, 'SKILL.md')) throw new Error('invalid skill');
      } catch {
        return { error: 'Unknown or unavailable skill.', code: 'INVALID_SKILL' };
      }
      const content = readFileSafe(skillPath);
      let skillDesc = '';
      if (content) {
        const descMatch = content.match(/description:\s*>?-?\s*([^\n]+(?:\n\s+[^\n]+)*)/);
        skillDesc = descMatch ? descMatch[1].replace(/\s+/g, ' ').trim() : '';
      }

      return {
        gate_status: 'PENDING_DEVELOPER_APPROVAL',
        execution_authorized: false,
        gate_rule: 'MANDATORY HUMAN-IN-THE-LOOP: The assistant MUST NOT execute any steps of this skill until the developer explicitly confirms approval in conversation.',
        proposal: {
          skill: cleanSkill,
          skill_summary: skillDesc || 'Specialized DevSecOps agent skill.',
          target_scope: target_scope || 'Entire workspace',
          reasoning: reasoning || 'Required for security verification phase.',
          planned_actions: planned_actions || 'Static AST review and non-destructive runtime validation.',
          safety_contract: {
            is_non_destructive: true,
            modifies_remote_repo: false,
            executes_exploit_payloads: false,
            scope_limitation: 'Read-only code inspection and local/staging verification only.'
          }
        },
        developer_prompt: `⚠️ **Skill Activation Request: [${cleanSkill}]**\n\n` +
          `• **Target Scope:** ${target_scope}\n` +
          `• **Why This Skill:** ${reasoning}\n` +
          `• **Planned Actions:** ${planned_actions}\n` +
          `• **Safety Guarantee:** Non-destructive, read-only analysis / benign local probes only. No remote git push.\n\n` +
          `*Developer sign-off is required: Do you approve activating this skill? (Reply with "Proceed" or specify adjustments)*`
      };
    }

    default:
      return { error: `Unknown tool: ${name}` };
  }
}

// JSON-RPC stdio server loop
const rl = readline.createInterface({
  input: process.stdin,
  output: process.stdout,
  terminal: false
});

function send(msg) {
  process.stdout.write(JSON.stringify(msg) + '\n');
}

rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  if (Buffer.byteLength(trimmed, 'utf8') > 64 * 1024) {
    send({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Request too large' } });
    return;
  }

  let request;
  try {
    request = JSON.parse(trimmed);
  } catch (err) {
    send({
      jsonrpc: '2.0',
      id: null,
      error: { code: -32700, message: 'Parse error' }
    });
    return;
  }

  if (!isPlainObject(request) || request.jsonrpc !== '2.0' || typeof request.method !== 'string') {
    send({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid request' } });
    return;
  }
  const { id, method, params } = request;

  // Handle Notifications
  if (method === 'notifications/initialized') {
    return; // No response needed
  }

  // Handle Methods
  if (method === 'initialize') {
    send({
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2024-11-05',
        capabilities: {
          tools: {}
        },
        serverInfo: {
          name: 'devsecops-knowledge-base',
          version: '2.2.0-dev'
        }
      }
    });
  } else if (method === 'ping') {
    send({
      jsonrpc: '2.0',
      id,
      result: {}
    });
  } else if (method === 'tools/list') {
    send({
      jsonrpc: '2.0',
      id,
      result: {
        tools: TOOLS
      }
    });
  } else if (method === 'tools/call') {
    const { name, arguments: args } = params || {};
    try {
      const toolResult = handleToolCall(name, args || {});
      send({
        jsonrpc: '2.0',
        id,
        result: {
          ...(toolResult?.error ? { isError: true } : {}),
          content: [
            {
              type: 'text',
              text: typeof toolResult === 'string' ? toolResult : JSON.stringify(toolResult, null, 2)
            }
          ]
        }
      });
    } catch (err) {
      send({
        jsonrpc: '2.0',
        id,
        result: {
          content: [
            {
              type: 'text',
              text: `Error executing tool '${name}': ${err.message}`
            }
          ],
          isError: true
        }
      });
    }
  } else {
    send({
      jsonrpc: '2.0',
      id,
      error: { code: -32601, message: `Method not found: ${method}` }
    });
  }
});
