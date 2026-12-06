# NIST SSDF, SLSA v1.0, OWASP SCVS & CycloneDX SBOM Guide

## 1. Enterprise Supply-Chain Pillars
- **NIST SP 800-218 (SSDF):** `PW.4` (Reuse existing well-secured software), `PS.1` (Protect all forms of code from unauthorized access and tampering), `PS.3` (Archive and protect each release).
- **SLSA v1.0 Build Tracks:**
  - **L1:** Scripted build + provenance generated.
  - **L2:** Hosted build service + authenticated provenance.
  - **L3:** Hardened isolated build platform + non-falsifiable provenance + commit-SHA pinned build actions.
- **OWASP SCVS (Software Component Verification Standard):** Inventory (SBOM), Provenance, Package Integrity (SRI hashes), and Secret Hygiene.

## 2. Hardening Checklist
1. Always install dependencies with `npm ci --ignore-scripts` in CI and Dockerfiles to neutralize malicious `postinstall` hooks (`SC-02`).
2. Enforce HTTPS-only registries and `sha512` Subresource Integrity (SRI) in lockfiles (`SC-01`).
3. Keep `.env` files out of Git (`.gitignore`); commit only `.env.example` with dummy placeholder values (`SC-03`).
4. Flag strong copyleft licenses (`AGPL-3.0`, `GPL-3.0`, `SSPL-1.0`) early before production distribution (`SC-04`).
5. Emit CycloneDX 1.5 JSON SBOMs (`sbom.cdx.json`) on every release and archive alongside signed artifacts (`SC-05`).
