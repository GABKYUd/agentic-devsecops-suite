---
name: supply-chain-sbom-governance
description: >-
  Enterprise software supply-chain security, lockfile SRI integrity, suspicious npm/pip lifecycle hook detection,
  working-tree secret scanning, SPDX license compliance, and CycloneDX 1.5 SBOM generation (NIST SSDF, SLSA v1.0, OWASP SCVS).
  Use when auditing dependencies, lockfiles, SBOMs, secret hygiene, or software supply-chain risks across repositories.
---

# Enterprise Supply-Chain, Secrets & SBOM Governance

> Posture: **A0 Observe (Read-Only)** by default. Never print plaintext secret values (always redact). Every finding is emitted with deterministic file/line evidence and validated against [supply-chain-finding.schema.json](./assets/supply-chain-finding.schema.json).

---

## 1. Control Coverage (NIST SSDF / SLSA v1.0 / OWASP SCVS)

| Control ID | Domain | Standard Mapping | What It Validates |
|---|---|---|---|
| `SC-01` | Lockfile & Dependency Integrity | NIST SSDF PW.4 / SLSA L2 | HTTPS-only `resolved` URLs, SHA-256/SHA-512 SRI hashes in `package-lock.json`, no floating `*`/`latest`/`http://` specs |
| `SC-02` | Lifecycle Hook Backdoors | MITRE ATT&CK T1195.002 | Suspicious `preinstall`/`install`/`postinstall` commands invoking `curl`, `wget`, `powershell`, `eval`, or `base64` |
| `SC-03` | Working-Tree Secret Hygiene | CIS / OWASP CICD-SEC-6 | Committed `.env` files, AWS keys (`AKIA*`), GitHub PATs, PEM private keys, live API keys, inline DB passwords (redacted) |
| `SC-04` | SPDX License Risk | Legal / Enterprise Governance | Copyleft licenses (`AGPL`, `GPL`, `SSPL`) in commercial bundles or missing root license declaration |
| `SC-05` | CycloneDX 1.5 SBOM | Executive Order 14028 / PCI 6.3.2 | Deterministic CycloneDX 1.5 SBOM generation (`purl` + SHA-512 hashes) directly from lockfiles |

---

## 2. Executable Workflow

1. **Run Read-Only Supply-Chain Audit (A0):**
   ```bash
   node ./scripts/audit-supply-chain.mjs <repo-path> --format text
   ```
2. **Emit Schema-Validated JSON + CycloneDX 1.5 SBOM:**
   ```bash
   node ./scripts/audit-supply-chain.mjs <repo-path> --format json --emit-sbom sbom.cdx.json
   ```
3. **Triage & Gate:**
   - Pass verified `Critical`/`High` findings through [bug-bounty-validator-gate](../bug-bounty-validator-gate/SKILL.md) (`evaluate_7_question_gate`).
   - Cross-check CI/CD SHA pinning and Cosign provenance with [container-k8s-hardening](../container-k8s-hardening/SKILL.md).

---

## 3. Companion Assets & References

| Resource | Purpose |
|---|---|
| [audit-supply-chain.mjs](./scripts/audit-supply-chain.mjs) | Zero-dependency A0 scanner for `SC-01`..`SC-05` + CycloneDX 1.5 SBOM emitter + schema validator |
| [supply-chain-finding.schema.json](./assets/supply-chain-finding.schema.json) | Draft 2020-12 JSON Schema for supply-chain findings |
| [01-ssdf-slsa-sbom-guide.md](./references/01-ssdf-slsa-sbom-guide.md) | NIST SP 800-218 SSDF, SLSA v1.0, OWASP SCVS & SBOM operational guide |
