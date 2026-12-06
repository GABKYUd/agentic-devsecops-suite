---
name: devsecops-mcp-kb
description: >-
  Interactive skill and reference for using the DevSecOps Knowledge Base MCP server tools.
  Use when querying vulnerability matrices, running 7-Question Gate evaluations, fetching incident playbooks, or querying Sigma rules via MCP.
---

# DevSecOps Knowledge Base MCP Server

The DevSecOps Knowledge Base MCP Server exposes the security knowledge base, 36 vulnerability classes (Web/API/Auth/Cloud-IaC/Container/K8s L1–L7/Supply-Chain/AI/MCP), 7-Question Gate evaluation engine, 7 incident response playbooks, 8 pipeline/SAST/MCP-proxy/hardening automation templates, and 14 non-destructive validation probes as callable Model Context Protocol (MCP) tools.

---

## 1. Server Configuration & Status

- **Server Location:** `.agents/mcp/server.js`
- **Config File:** `.agents/mcp_config.json` (or `.agents/plugins/devsecops-suite/mcp_config.json`)
- **Runtime:** Node.js (zero external dependencies)
- **Transport:** Standard JSON-RPC 2.0 over `stdio`
- **Security Controls:** Cryptographic `approval_token` gate (60-minute TTL) + Target Perimeter Guard (`localhost` / RFC 1918 / `*.local` / `*.internal` / `DEVSECOPS_ALLOWED_HOSTS`) + Mandatory Developer Skill Approval Gate (`explain_and_request_skill_approval`)

---

## 2. Available MCP Tools

### `lookup_vulnerability_class`
Retrieves full specifications for any of the 36 vulnerability classes:
- **Parameters:** `vuln_name` (`01`..`36` or IDs including `container_escape`, `k8s_rbac_priv_esc`, `supply_chain_cicd`, `k8s_network_exposure`, `host_credential_tampering`, `k8s_admission_control_bypass`, `k8s_control_plane_misconfig`, `ai_agent_sandbox_escape`, `llm_prompt_injection`, `mcp_tool_abuse`, `dependency_lifecycle_hook`, `mcp_tool_poisoning_oauth`, `cloud_iac_iam_escalation`, `cloudflare_worker_misconfig`, `agentic_confused_deputy`)
- **Returns:** CWE, MITRE ATT&CK/ATLAS, mechanics, Semgrep SAST rule, benign staging DAST probe, 7-Q checklist, Sigma detection rule, and remediation.

### `list_vulnerability_classes`
Lists all 36 classes with their category and IDs.
- **Parameters:** `category` (optional filter, e.g. `"Container & Kubernetes"`, `"Cloud & Edge IaC"`, `"Supply Chain & Infrastructure"`, `"AI & Container Isolation"`).

### `evaluate_7_question_gate`
Runs the automated 7-Question triage filter on any candidate vulnerability finding.
- **Parameters:**
  - `finding_id`: Unique identifier (e.g. `"FINDING-001"`)
  - `vuln_class`: Identifier (`"sqli"`, `"idor"`, `"ssrf"`, etc.)
  - `source_to_sink_evidence`: String showing dataflow trace
  - `access_prerequisites`: `"unauthenticated"`, `"standard_user"`, `"admin"`, `"internal_network"`, or `"physical"`
  - `business_impact`: Impact statement
  - `is_unique`: Boolean
  - `is_in_scope`: Boolean
  - `deterministic_repro_steps`: Concrete reproduction string
  - `target_endpoint`: Affected route/file
- **Returns:** Gate verdict (`PASSED_GATE` / `REJECTED_OR_DOWNGRADED`), 7 criteria evaluations, Developer PR patch requirements, Blue Team Sigma rule requirements, and formatted `findings-manifest.json` pipeline contract entry.

### `get_incident_playbook`
Retrieves step-by-step 6-phase response checklists for critical incident types.
- **Parameters:** `incident_type` (`phishing`, `ransomware`, `ad_compromise`, `c2_beacon`, `cloud_credential`, `web_app_exploitation`, `container_k8s`).

### `list_incident_playbooks`
Lists all 7 playbooks and their trigger conditions.

### `get_detection_rule`
Retrieves illustrative Sigma detection rules for high-frequency attack techniques.
- **Parameters:** `technique` (e.g. `"lsass"`, `"kerberoasting"`, `"sqli"`, `"ssrf"`, `"cicd"`).

### `search_security_kb`
Performs full-text search across all markdown reference documents in `.agents/`.
- **Parameters:** `query` (search term), `max_results` (optional, default 5).

### `get_pipeline_automation`
Retrieves CI/CD, SAST rulepack, MCP policy proxy, and K8s hardening automation templates (8 assets):
- **Parameters:** `asset` (`"github_actions_workflow"`, `"sarif_triage_script"`, `"manifest_contract"`, `"k8s_hardened_baseline"`, `"supply_chain_gate_ci"`, `"semgrep_enterprise_pack"`, `"reusable_paved_road_ci"`, `"mcp_policy_proxy"`).

### `get_wsl_validation_probe`
Generates non-destructive WSL Kali Linux / `kubectl` / Node validation probe commands to verify code, cloud IaC, K8s, and AI/MCP findings and eliminate false positives.
- **Parameters:**
  - `approval_token`: Mandatory cryptographic token issued by `evaluate_7_question_gate` upon passing the gate (probing refused without a valid token).
  - `vuln_class`: Web/API (`"sqli"`, `"nosqli"`, `"idor"`, `"ssrf"`, `"path_traversal"`, `"cors"`, `"command_injection"`, `"jwt"`, `"jwt_tampering"`, `"ssti"`, `"crlf"`, `"csv_injection"`, `"mass_assignment"`, `"ai_prompt_injection"`, `"sneaky_unicode"`, `"smuggling_403_bypass"`, `"graphql_abuse"`, `"race_condition"`), Container/K8s/Supply-Chain L1–L7 + AI (`"container_escape"`, `"k8s_psa_check"`, `"k8s_rbac_priv_esc"`, `"k8s_network_exposure"`, `"k8s_control_plane"`, `"k8s_admission_policy"`, `"supply_chain_cicd"`, `"ai_agent_sandbox"`), or Cloud/Edge/Live-RedTeam (`"cloudflare_worker"`, `"terraform_iac"`, `"ai_redteam_asr"`).
  - `target_url`: Restricted to loopback (`localhost`, `127.0.0.1`), RFC 1918 private subnets, `*.local`/`*.internal`/`*.example.com`, or `DEVSECOPS_ALLOWED_HOSTS`.
  - `method`: HTTP method (`GET`, `POST`, etc.)
  - `param_name`: Parameter name (optional)
  - `auth_header`: Authorization header (optional)
- **Returns:** Exact Kali Linux WSL2, Docker, and VM SSH validation commands, expected vulnerable signal, and expected safe/neutralized signal.

### `list_available_skills`
Lists all 17 available purple-team, container/K8s, supply-chain, SAST, cloud IaC, threat-modeling, and AI/MCP skills in `.agents/skills/`.

### `explain_and_request_skill_approval`
Generates a structured Skill Transparency Brief and Developer Approval Gate prompt required before executing any audit skill (`skill_name`, `target_scope`, `reasoning`, `planned_actions`).

---

## 3. Example MCP Tool Calls

### Checking an IDOR vulnerability:
```json
{
  "name": "lookup_vulnerability_class",
  "arguments": {
    "vuln_name": "idor"
  }
}
```

### Running the 7-Question Gate on a finding:
```json
{
  "name": "evaluate_7_question_gate",
  "arguments": {
    "finding_id": "REC-01",
    "vuln_class": "idor",
    "source_to_sink_evidence": "Receipt.findByPk(req.params.id) does not filter by req.user.id in /api/receipts/:id",
    "access_prerequisites": "standard_user",
    "business_impact": "Standard user can view any customer receipt containing personal data and financial totals",
    "is_unique": true,
    "is_in_scope": true,
    "deterministic_repro_steps": "GET /api/receipts/456 with User 123 bearer token returns HTTP 200 with receipt data",
    "target_endpoint": "/api/receipts/:id"
  }
}
```
