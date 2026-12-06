# Enterprise DevSecOps Maturity Rubric (NIST SSDF / OWASP SAMM / SLSA / CIS)

## 1. Framework Crosswalk
- **NIST SP 800-218 (SSDF):** PO (Prepare), PS (Protect Software), PW (Produce Well-Secured Software), RV (Respond to Vulnerabilities).
- **OWASP SAMM v2:** Governance, Design, Implementation, Verification, Operations (Maturity 0–3 mapped onto L0–L4).
- **SLSA v1.0:** Build L1 (scripted) -> L2 (hosted provenance) -> L3 (hardened non-falsifiable builds, SHA-pinned steps).
- **CIS Benchmarks & NIST SP 800-190:** Container images (L1), CI/CD (L2), Supply Chain (L3), Runtime/PSA (L4), Control Plane/etcd (L5), Network/RBAC/Secrets (L6), Admission/Gateway (L7).

## 2. Strict Anti-Inflation Rules (No Assumptions)
1. Static playbooks or YAML templates alone NEVER qualify a system for Level 3 (`Verified`) — live enforcement evidence (running admission controller, Cosign verification output, active SIEM detection test) is required.
2. Any project with an active `Critical` finding (e.g., committed unredacted secret, unpinned CI actions on production workflows, privileged pod) is capped at **Level 1** until remediated and re-verified.
3. Missing external runtime binaries (e.g., `trivy`, `cosign`, `semgrep`, live `kubectl` cluster) are recorded explicitly as **Environment Runtime Gaps**, never glossed over.
