---
name: bug-hunting-orchestrator
description: >-
  Master 5-phase vulnerability hunting orchestrator (Surface map -> Hunt -> 7-Q Gate -> Dual-Output -> Validate).
  Use when conducting a complete autonomous defensive security audit across a codebase, feature, or API.
---

# Master Bug Hunting Orchestrator

The Master Bug Hunting Orchestrator executes a closed-loop defensive audit across 5 sequential phases:
1. **Attack Surface Discovery** (Recon & AST Mapping)
2. **Autonomous Vulnerability Hunting** (Dataflow, Logic, Cloud/Edge IaC, Supply-Chain, Infrastructure & AI Tracing across 36 classes including L1–L7 K8s, Cloudflare/Terraform, SBOM, SAST & MCP)
3. **The Strict 7-Question Gate** (Evidence completeness — `READY_FOR_HUMAN_REVIEW` vs `HYPOTHESIS`, untrusted input guard, independent authorization)
4. **Dual-Sided Output Synthesis** (Developer PR Patch + Blue Team Detection Rule)
5. **Continuous Purple Team Validation** (Atomic Verification & CI/CD Telemetry)

---

## The 5-Phase Workflow

### Phase 1: Attack Surface Discovery
Activate the specialized skill [bug-hunting-recon-surface](../bug-hunting-recon-surface/SKILL.md) to discover:
- All route definitions (Express, Fastify, Next.js, Django, Flask, etc.).
- Authentication tiers (Tier 0: Public, Tier 1: User, Tier 2: Admin).
- Sensitive sinks: Database drivers (`db.query`), system execution (`child_process`), file writes (`fs`), outbound HTTP (`fetch`, `axios`).

### Phase 2: Vulnerability Hunting
Dispatch specialized inspection skills based on the identified components:
- **Injection & RCE:** [vuln-hunting-injection-rce](../vuln-hunting-injection-rce/SKILL.md) for SQLi, NoSQLi, Command Injection, SSTI, Deserialization, XXE.
- **Access Control & Auth:** [vuln-hunting-auth-access-control](../vuln-hunting-auth-access-control/SKILL.md) for IDOR/BOLA, JWT, OAuth, Mass Assignment (BOPLA).
- **Network, Boundaries & Logic:** [vuln-hunting-network-ssrf-logic](../vuln-hunting-network-ssrf-logic/SKILL.md) for SSRF, Path Traversal, CORS, TOCTOU Race Conditions, GraphQL, CI/CD injection.
- **Containers, Kubernetes (L1–L7), Supply Chain & AI Sandboxes:** [container-k8s-hardening](../container-k8s-hardening/SKILL.md) for Dockerfiles (L1), CI/CD pipelines (L2), SBOM/provenance (L3), Pod Security `restricted` (L4), control plane/etcd KMS v2 (L5), NetworkPolicy/RBAC/Secrets (L6), CEL/Kyverno admission & Gateway API (L7), and AI sandboxes (`audit-l1-l7.mjs`, adhering strictly to A0 Observe -> A1 Propose -> A2 Lab Apply -> A3 Human-only Prod).
- **Supply-Chain, Secrets & SBOM Governance:** [supply-chain-sbom-governance](../supply-chain-sbom-governance/SKILL.md) for lockfile SRI integrity, suspicious npm lifecycle hooks, working-tree secret scanning, SPDX license audits, and CycloneDX 1.5 SBOM emission (`audit-supply-chain.mjs`).
- **Multi-Language SAST & SARIF Export:** [appsec-sast-semgrep-orchestrator](../appsec-sast-semgrep-orchestrator/SKILL.md) for active-vs-test SAST scanning across JS/TS/Python/C++, SARIF 2.1.0 export, and custom 12-rule Semgrep YAML pack (`run-sast-suite.mjs`).
- **AI/LLM & MCP Server Guardrails:** [ai-llm-secops-guardrails](../ai-llm-secops-guardrails/SKILL.md) for OWASP LLM Top 10 (2025), invisible Unicode/BiDi steganography, LLM-to-sink agency, unsafe model loaders, and MCP server tool-boundary audits (`audit-ai-secops.mjs`).
- **Design-Time Threat Modeling & Security ADRs (L6):** [architecture-threat-modeling](../architecture-threat-modeling/SKILL.md) for STRIDE + MITRE ATLAS + Google SAIF + OpenAI Instruction Hierarchy threat modeling before coding (`generate-threat-model.mjs`).
- **Cloud, Serverless & Edge IaC (L6):** [cloud-iac-iam-hardening](../cloud-iac-iam-hardening/SKILL.md) for Cloudflare Workers (`wrangler.jsonc`), Terraform IAM/Storage/IMDSv2, time-boxed `exceptions.schema.json`, and the central SHA-pinned reusable CI paved road (`audit-cloud-iac.mjs`).
- **Deterministic AI/MCP Policy Fixtures & Reference Preflight:** [ai-llm-redteam-and-mcp-proxy](../ai-llm-redteam-and-mcp-proxy/SKILL.md) for 20 adversarial policy fixtures, four benign controls, and a reference preflight with pinned registry and independently authenticated identity (`run-ai-redteam-eval.mjs`).
- **Enterprise Maturity Benchmarking:** [devsecops-compliance-maturity-assessor](../devsecops-compliance-maturity-assessor/SKILL.md) for unified portfolio scoring & Fleet KPIs against NIST SSDF, OWASP SAMM, SLSA, CIS & NIST 800-190 (`assess-enterprise-maturity.mjs`).

### Phase 3: The 7-Question Gate Triage
Before any finding is reported or escalated, pass it through [bug-bounty-validator-gate](../bug-bounty-validator-gate/SKILL.md) or invoke the MCP tool `evaluate_7_question_gate`.
All 7 evidence criteria must be satisfied for human review; the result does not validate evidence or authorize actions:
1. **Direct Exploitability:** Concrete source-to-sink data path without framework neutralization.
2. **Access Prerequisites:** Explicit tier requirement identified.
3. **Demonstrable Business Impact:** Real Confidentiality, Integrity, or Availability loss.
4. **Novelty & Deduplication:** Independent root cause, not duplicate middleware symptom.
5. **Scope Verification:** Verified within first-party target boundary.
6. **Deterministic Reproducibility:** Exact test sequence documented.
7. **Severity Classification:** Aligned with business risk (CVSS/CWE).

### Phase 4: Dual-Sided Outputs
For every independently verified and reviewed finding, produce two distinct outputs:
1. **Developer Remediation Package:**
   - Architectural root-cause fix (parameterization, authorization check at data layer).
   - Automated regression unit/integration test.
2. **Blue Team Detection Rule:**
   - Sigma rule for SIEM/EDR detection.
   - WAF virtual patch rule or log alert query.
   - Entry appended to `findings-manifest.json` for CI/CD tracking.

### Phase 5: Continuous Purple Team Validation
- Prefer isolated local regression fixtures and approved read-only L1–L7 inspection. The legacy MCP probe tool returns only a signed-receipt-bound lab review plan. It does not execute or authorize testing. Follow [execution boundaries](../../../docs/execution-boundaries.md).
- Validate infrastructure findings against [finding.schema.json](../container-k8s-hardening/assets/finding.schema.json) and application findings against `findings-manifest.json`.
- Record local synthetic replay separately from independently authorized staging SIEM/WAF integration validation.
- Verify pipeline enforcement via [devsecops-pipeline-automation.md](./references/devsecops-pipeline-automation.md).

---

## References & Tools
- Reference Matrix (36 classes): [purple-team-vuln-class-matrix.md](./references/purple-team-vuln-class-matrix.md)
- Methodology: [purple-team-automation-methodology.md](./references/purple-team-automation-methodology.md)
- Container & K8s L1–L7 Catalog: [control-catalog.yaml](../container-k8s-hardening/assets/control-catalog.yaml)
- MCP Tools: Use `list_vulnerability_classes`, `lookup_vulnerability_class`, `evaluate_7_question_gate`, `get_pipeline_automation`, and `get_wsl_validation_probe` via [devsecops-mcp-kb](../devsecops-mcp-kb/SKILL.md).
