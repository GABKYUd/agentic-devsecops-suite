# 🛡️ Agentic DevSecOps Suite
### *Autonomous Purple-Team Engineering & Vulnerability Validation Framework for AI Coding Assistants*

<p align="center">
  <img src="https://img.shields.io/badge/TEMPLATE-100%25%20FREE%20%26%20OPEN%20SOURCE-00f0ff?style=for-the-badge&logo=open-source-initiative&logoColor=black" />
  <img src="https://img.shields.io/badge/MAINTAINED%20BY-KYO%20INC-7928ca?style=for-the-badge&logo=shield&logoColor=white" />
  <img src="https://img.shields.io/badge/STANDARDS-MITRE%20ATT%26CK%20%E2%80%A2%20CWE-1b1035?style=for-the-badge&logo=target&logoColor=white" />
  <img src="https://img.shields.io/badge/LICENSE-MIT-green?style=for-the-badge" />
</p>

---

## 🌌 Overview

The **Agentic DevSecOps Suite** is an open-source, modular purple-team engineering framework designed to transform AI coding assistants (Google Antigravity, Cursor, Claude Code, GitHub Copilot, Windsurf) into **rigorous, empirically validated defensive security partners**.

The suite provides a **5-Phase Closed-Loop Methodology** and **7-Question Evidence Review** to reduce unverified security findings. Read-only knowledge and review planning are the default. Neither a model claim nor a reproduced finding authorizes execution.

```mermaid
graph TD
    A["Phase 1: Recon & Attack Surface Mapping"] --> B["Phase 2: Deep Vulnerability Hunting"]
    B --> C{"Phase 3: Evidence Review + Independent Authorization"}
    C -->|Insufficient Evidence| D["HYPOTHESIS: Retain for Review"]
    C -->|Independently Verified Finding| E["Phase 4: Dual-Sided Output Synthesis"]
    E --> F["Developer PR Patch (AppSec Fix)"]
    E --> G["Blue Team Detection Rule (Sigma / WAF)"]
    F --> H["Phase 5: Continuous Purple Team Validation (DAST / Harness)"]
    G --> H
```

---

## 💡 How & Why This Suite Was Built

### The Problem With Traditional AI Code Auditing
When standard Large Language Models (LLMs) are asked to *"audit this codebase for security"*, they commonly suffer from two critical failures:
1. **Static AST Hallucinations & False Positives:** LLMs flag raw string patterns as critical SQLi or XSS even when underlying frameworks (such as React JSX auto-escaping, ORM parameter bindings, or Cloudflare Workers) completely neutralize the issue in practice.
2. **One-Sided, Non-Actionable Criticisms:** The assistant dumps a list of theoretical criticisms without providing tested root-cause code patches, automated regression tests, or telemetry detection rules for security operations.

### The Engineering Solution
Developed at **KYO INC** during high-assurance application audits, this framework was created to establish a **verifiable, zero-unverified-findings policy**:
* **Every confirmed finding requires independent evidence review** (e.g. reproducible regression evidence) before it becomes a blocking finding; incomplete evidence remains a hypothesis.
* **Every accepted finding must produce dual-sided outputs**: an architectural code fix for the software engineer AND a Sigma / WAF detection rule for the blue team.

---

## 🎁 A Free, Modular Template: Adopt What Matters to You

> [!NOTE]
> **This repository is a free, MIT-licensed template.** You do **not** need to adopt the entire suite at once. 
> Modular by design, you can pick and choose only the specific skills and playbooks relevant to your stack and discard the rest.

### 🧭 Adoption Guide: What to Pick for Your Project

| Your Project Focus | What to Adopt | What You Can Skip |
| :--- | :--- | :--- |
| **Web Apps & REST/GraphQL APIs** | • `bug-hunting-recon-surface`<br>• `vuln-hunting-auth-access-control`<br>• `vuln-hunting-injection-rce` | Skip Active Directory & Cloud Infrastructure playbooks. |
| **CI/CD & Supply Chain Security** | • `devsecops-pipeline-automation.md`<br>• `bug-bounty-validator-gate`<br>• `threat-intel-skills-distiller` | Skip application-specific routing heuristics. |
| **SOC & Incident Response Readiness** | • `incident-response-playbooks`<br>• `detection-rules-starter-reference.md`<br>• `devsecops-defense-playbooks.md` | Skip static source code reconnaissance. |
| **AI Assistants with MCP Support** | • `.agents/mcp/server.js` (11 tools, 36 classes)<br>• `devsecops-mcp-kb`<br>• `ai-llm-secops-guardrails`<br>• `ai-llm-redteam-and-mcp-proxy` | Read-only MCP planner, 20 deterministic policy fixtures, and a reference preflight requiring trusted authentication and a reviewed registry fingerprint. |
| **Containers, Kubernetes (L1–L7) & Cloud/Edge IaC** | • `container-k8s-hardening`<br>• `cloud-iac-iam-hardening`<br>• `supply-chain-sbom-governance`<br>• `architecture-threat-modeling` | Enforce L1–L7 K8s/Docker/CI controls, CIDR-verified NetworkPolicies, CEL/Kyverno policies, Cloudflare Workers, Terraform IaC, CycloneDX 1.5 SBOMs & STRIDE/SAIF ADRs. |
| **AppSec SAST & Enterprise Benchmarking** | • `appsec-sast-semgrep-orchestrator`<br>• `devsecops-compliance-maturity-assessor` | Run active-vs-test multi-language SAST with SARIF 2.1.0 export, custom 12-rule Semgrep pack, and Fleet KPI maturity scoring (NIST SSDF, OWASP SAMM, SLSA v1.0). |

---

## ⚖️ What to Adopt vs. What to Avoid

### ✅ Best Practices to Adopt:
* **Enforce the 7-Question Gate:** Never mark an unreviewed candidate as confirmed or automatically block a build based solely on static code patterns. Ensure direct reachability, identify access prerequisites, and prove business impact.
* **Skill Transparency & Developer Approval Gate:** Autonomous agents must never silently or unilaterally activate audit skills or trigger inspection routines in the background. Before any skill is selected or executed, the agent must clearly explain to the developer *why* the skill is needed, *what* files or routes it will analyze, and *what* probes/tools it will run — requiring explicit developer sign-off (`Proceed / Reject`) before taking action.
* **Dual-Sided Output:** Always pair an AppSec code patch with a corresponding Blue Team detection rule (Sigma / log query / WAF signature).
* **Strict Remote Push Gate:** Never permit automated agents to push to remote git repositories without prior explicit user approval.
* **Defense-in-Depth Defaults:** Always mandate baseline security headers (`Helmet`/`CSP`), CORS origin allowlists, and rate-limiting on unauthenticated endpoints.

### 🚫 Anti-Patterns to Avoid:
* **Avoid Offensive-Only Weaponization:** Do not use AI agents to generate novel functional exploits or weaponized malware payloads against targets. Keep the scope strictly defensive, remediative, and detection-focused.
* **Avoid Monolithic Prompt Dumps:** Don't dump 50 pages of instructions into every prompt. Use specialized, on-demand skills (`SKILL.md`) that activate only when auditing relevant subsystems.
* **Avoid Hardcoded Secrets:** Never hardcode API keys, production tokens, or private credentials in agent configuration files or git history.

---

## 📁 Repository Structure

```text
agentic-devsecops-suite/
├── .agents/
│   ├── AGENTS.md                              # Core threat modeling, MITRE ATT&CK & defensive rules
│   ├── INDEX.md                               # Master reference sitemap & documentation index
│   ├── purple-team-vuln-class-matrix.md       # Comprehensive 36 vulnerability class purple matrix (Web/API/K8s L1-L7/Cloud/AI/MCP)
│   ├── purple-team-automation-methodology.md  # The 5-Phase operational methodology
│   ├── container-k8s-hardening-playbook.md    # Indexed Container, Kubernetes (L1-L7), CI/CD & AI sandbox reference
│   ├── kali-tools-defense-encyclopedia.md     # Kali-distilled SQLMap, Nuclei, Nikto/SecLists & Nmap defense reference
│   ├── agentic-bug-hunter-defense.md          # Anti-ReAct, anti-steganography & parser hardening playbook
│   ├── devsecops-pipeline-automation.md       # GitHub Actions CI/CD security gate blueprints & SARIF triage
│   ├── devsecops-defense-playbooks.md         # Blue team defense & hardening guides
│   ├── detection-rules-starter-reference.md   # Baseline Sigma detection rules
│   ├── playbook-*.md                          # 7 Dedicated Incident Response Playbooks
│   ├── mcp/
│   │   └── server.js                          # 11-tool read-only MCP knowledge service and externally approved lab-plan review
│   ├── mcp_config.json                        # Portable Model Context Protocol configuration
│   └── skills/                                # 17 Validated, Executable Agent Skills (SKILL.md + scripts + assets + references)
│       ├── bug-hunting-orchestrator/          # Master 5-phase orchestrator
│       ├── bug-hunting-recon-surface/         # Route, K8s, Cloud & AI attack surface discovery
│       ├── bug-bounty-validator-gate/         # 7-Question Gate triage filter & schema contracts
│       ├── vuln-hunting-auth-access-control/  # IDOR, JWT, OAuth, Mass Assignment, K8s RBAC & credential sealing
│       ├── vuln-hunting-injection-rce/        # SQLi, NoSQLi, CmdI, SSTI, Deserialization, XXE, Container/AI escape
│       ├── vuln-hunting-network-ssrf-logic/   # SSRF, Path Traversal, CORS, TOCTOU, GraphQL, CI/CD & K8s NetPol
│       ├── container-k8s-hardening/           # L1-L7 + AI K8s/Docker/CI auditor (CIDR math), CEL/Kyverno policies & validator
│       ├── supply-chain-sbom-governance/      # Lockfile SRI, lifecycle hooks, git-history secrets, exceptions & CycloneDX 1.5 SBOM
│       ├── appsec-sast-semgrep-orchestrator/  # Calibrated JS/TS/Py/C++ SAST, intra-file taint, SARIF 2.1.0 & Semgrep pack
│       ├── ai-llm-secops-guardrails/          # OWASP LLM/Agentic ASI01-ASI06, Anthropic MCP OAuth 2.1, OpenAI Instruction Hierarchy
│       ├── ai-llm-redteam-and-mcp-proxy/      # 20 deterministic policy fixtures and reference policy preflight
│       ├── cloud-iac-iam-hardening/           # Cloudflare Workers (wrangler.jsonc), Terraform IAM/IMDSv2 & reusable SHA-pinned CI
│       ├── architecture-threat-modeling/      # Auto STRIDE + MITRE ATLAS + Google SAIF Threat Model & Mermaid ADR generator
│       ├── devsecops-compliance-maturity-assessor/ # Anti-inflation Fleet KPI & Enterprise Maturity Assessor (SSDF/SAMM/SLSA/CIS)
│       ├── threat-intel-skills-distiller/     # 4-pillar CVE distiller (Semgrep, test, Sigma, K8s admission policy)
│       ├── incident-response-playbooks/       # 7 self-contained 6-phase IR playbooks + K8s forensic NetworkPolicy containment
│       └── devsecops-mcp-kb/                  # 11-tool MCP server interaction guide
├── .github/workflows/ci.yml                   # SHA-pinned CI, deterministic L1–L7 and MCP policy tests
├── .gitattributes                             # Normalized LF line endings
├── .gitignore                                 # Clean exclusion rules
├── CONTRIBUTING.md                            # Open-source contribution guidelines
├── LICENSE                                    # MIT License
├── package.json                               # MCP executable package definition
├── README.md                                  # You are here
├── SECURITY.md                                # Vulnerability reporting & security policy
├── docs/                                      # Security contract, threat model, authorization, isolation, assurance
├── tests/                                     # Authorization and policy boundary regressions
└── tools/                                     # Separately controlled operator signing utility
```

---

## 🚀 Quickstart: Integrating Into Your Project

### 1. Drop Into Your Repository
For read-only knowledge and skills, independently verify a signed skill release before copying the `.agents/` folder into the root of your existing codebase. See [skill release integrity](docs/skill-release-integrity.md). Prefer keeping the full reviewed checkout (including `docs/`, `tools/` and `tests/`) for operator approval setup and verification. The private approval signing key must never be copied into an agent workspace.
```bash
cp -r .agents /path/to/your/project/
```

### 2. Configure Your AI Assistant
* **Antigravity / Cursor:** Point your agent customizations or workspace rules to `.agents/AGENTS.md`. The skills in `.agents/skills/*/SKILL.md` will be discovered and loaded dynamically on demand.
* **Model Context Protocol (MCP):** If your assistant supports MCP, register the DevSecOps knowledge server in your editor's MCP configuration. The MCP server exposes read-only knowledge lookups, evidence completeness triage and skill proposals. A skill proposal is not approval; the legacy validation tool now returns a read-only plan only with a separately signed operator receipt:
  ```json
  {
    "mcpServers": {
      "devsecops-knowledge": {
        "command": "node",
        "args": ["./.agents/mcp/server.js"]
      }
    }
  }
  ```

### 3. Prompting Your Assistant
You can invoke the workflow directly in conversation:
> *"Run the bug-hunting-orchestrator across our API endpoints to map our attack surface, inspect access controls, and evaluate any findings through the 7-Question Gate."*

---

## Security architecture and safe adoption

Start with [the security architecture contract](docs/security-architecture.md). It describes enforced controls, assumptions and remaining gaps.

| Mode | Workflow |
|---|---|
| Beginner (default) | Authorized read-only review, explanation, proposed remediation and regression tests. |
| Practitioner | Independent evidence review and explicitly approved local lab **plan**. Active testing requires a separate isolated, human-controlled runner. |
| Advanced | Integrate independently authenticated context, trusted registry pins and host-enforced runtime isolation; verify the deployment separately. |

### Migration from the former approval token workflow

- `evaluate_7_question_gate` returns `READY_FOR_HUMAN_REVIEW` or `HYPOTHESIS`, not an execution token. A complete proposal is not independent proof.
- `get_wsl_validation_probe` is a compatibility name for a read-only local lab validation plan. It requires a single-use, short-lived, externally signed receipt for an exact finding, class and literal loopback target. It does not return shell commands, accept credentials or perform network requests.
- `explain_and_request_skill_approval` returns a proposal only. Host policy is responsible for enforcing actual permission.

For optional cryptographic verification of JWT access tokens in the reference preflight, see [trusted identity integration](docs/identity-integration.md). The beginner workflow does not require an identity provider. Advanced operators can use the optional [fixed sandbox runner](docs/sandbox-execution.md), [authenticated audit ledger](docs/audit-evidence.md), and [integration verification guide](docs/integration-verification.md). For specialist-level assurance, run the [disposable TLS identity and collector lab](docs/live-integration-lab.md) and, only after choosing an agent and receiving explicit authorization, the [optional model evaluation](docs/model-evaluation.md). These are not production enforcement for an AI agent by themselves.

See [authorization setup and receipt migration](docs/authorization-model.md), [execution boundaries](docs/execution-boundaries.md), [threat model](docs/threat-model.md) and [verification assurance](docs/verification-assurance.md).

Only test systems you own or have explicit authorization to assess. The framework does not enforce a sandbox for other tools available to an AI coding agent; keep execution privileges disabled by default. Educational reference material is not authorization to run commands.

---

## Verification commands

Run deterministic self-checks locally or in CI. Optional native tool and isolated infrastructure checks require a separately authorized lab:

```bash
npm test                  # Authorization regressions + master skill/fixture/MCP suite
npm run test:authorization # Focused signed receipt and plan tests
npm run test:identity      # Offline asymmetric JWT and MCP policy integration tests
npm run test:sandbox       # Local sandbox contract and fixed worker tests
npm run test:audit         # Authenticated local decision-chain tests
npm run verify:integration # Offline integration evidence report (no external service)
npm run verify:lab        # Real disposable local TLS/HTTP lab; Linux/WSL + OpenSSL
# Optional: see docs/model-evaluation.md to select and authorize a live model
npm run redteam           # 20 deterministic policy scenarios, 4 benign fixtures, reviewed registry hash
npm run verify:k8s        # Reports external Kubernetes assurance gate; no cluster writes or implicit contact
npm run verify:supply-chain # Live Syft CycloneDX SBOM + Trivy IaC/FS + Cosign sign/verify & tamper rejection
npm run verify:semgrep    # Live native/WSL2 Semgrep rulepack --validate + Red/Green SARIF 2.1.0 gate
npm run verify:cspm       # Live Trivy Terraform HCL Red/Green + Cloud/Edge CSPM policy evaluation
npm run verify:siem       # Disposable local HTTP fixture + local detection replay (not external Sentinel)
npm run self-audit        # Read-only L1-L7, Supply-Chain & AI/MCP self-audit
npm run assess -- --no-live # Read-only/static assessment; does not imply live production verification
```

---

Fixture results are not live LLM attack-success or production false-positive rates. See [verification and assurance](docs/verification-assurance.md) for scope and limitations.

## 📜 License & Attribution

This project is licensed under the **MIT License** — you are free to modify, distribute, and embed this template into personal, open-source, or commercial projects.

Maintained with 🛡️ by **Gabriel Kyo** & **[KYO INC](https://github.com/GABKYUd)**.
Contributions, issues, and discussions are welcome!
