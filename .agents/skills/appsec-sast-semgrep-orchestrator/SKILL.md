---
name: appsec-sast-semgrep-orchestrator
description: >-
  Enterprise multi-language SAST orchestration, custom Semgrep YAML rulepack, SARIF 2.1.0 export, and active-path vs test-path
  triage across JS/TS, Python, SQL, and C/C++ codebases (OWASP ASVS v4.0.3, CWE Top 25, NIST SSDF PW.7).
  Use when running static application security testing, exporting SARIF reports, or auditing code sinks before dynamic validation.
---

# AppSec SAST & Semgrep Orchestrator

> Posture: **A0 Observe (Read-Only)**. Every static match starts as `Status: Hypothesis` until verified via source-to-sink review or a benign staging probe ([bug-bounty-validator-gate](../bug-bounty-validator-gate/SKILL.md)). Test/mock files are automatically isolated (`is_test: true`) to keep production signal high.

---

## 1. Covered Rule Classes (JS/TS, Python, C/C++, YAML)

| Rule ID | CWE | MITRE ATT&CK | Detection Target |
|---|---|---|---|
| `SAST-SQLI-01` | CWE-89 | T1190 | Template-literal / concatenated SQL queries (`query`, `execute`, `all`, `get`, `run`, `$queryRawUnsafe`) |
| `SAST-CMDI-01` | CWE-78 | T1059 | Dynamic shell execution (`exec`, `execSync`, `os.system`, `subprocess.*shell=True`) |
| `SAST-EVAL-01` | CWE-95 | T1059 | Arbitrary code evaluation (`eval(`, `new Function(`, `vm.runInNewContext(`) |
| `SAST-PATH-01` | CWE-22 | T1083 | Sibling-prefix traversal bug (`startsWith(BASE_DIR)` without `+ path.sep`) or direct `req.*` in `fs.*`/`sendFile` |
| `SAST-JWT-01` | CWE-347 | T1556 | `jwt.verify(` without `algorithms:` pinning or `jwt.decode(` used without verification |
| `SAST-SSRF-01` | CWE-918 | T1071 | Outbound `fetch`/`axios` called directly with `req.body`/`req.query` URL |
| `SAST-XSS-01` | CWE-79 | T1189 | Unsafe DOM sinks (`dangerouslySetInnerHTML`, `innerHTML =`, `document.write(`) |
| `SAST-CORS-01` | CWE-942 | T1189 | Wildcard CORS (`*`) combined with `credentials: true` |
| `SAST-CRYPTO-01` | CWE-327 / CWE-295 | T1557 | Weak MD5/SHA1 digests or TLS bypass (`rejectUnauthorized: false`) |
| `SAST-CPP-01` | CWE-120 / CWE-787 | T1190 | Unbounded C/C++ string/buffer sinks (`strcpy`, `strcat`, `sprintf`, `gets`) |

---

## 2. Executable Workflow

1. **Run Built-In Zero-Dependency SAST Scanner (Works on Windows & Linux/WSL):**
   ```bash
   node ./scripts/run-sast-suite.mjs <repo-path> --format text
   ```
2. **Export SARIF 2.1.0 for GitHub Code Scanning / 7-Question Gate Triage:**
   ```bash
   node ./scripts/run-sast-suite.mjs <repo-path> --sarif-out results.sarif.json
   ```
3. **Run Custom Semgrep Rulepack in Linux CI / Semgrep Runner:**
   ```bash
   semgrep scan --config ./rules/devsecops-enterprise-pack.yaml --sarif --output semgrep.sarif <repo-path>
   ```

---

## 3. Companion Assets & References

| Resource | Purpose |
|---|---|
| [run-sast-suite.mjs](./scripts/run-sast-suite.mjs) | Zero-dependency multi-language SAST engine with active-vs-test tagging & SARIF 2.1.0 output |
| [devsecops-enterprise-pack.yaml](./rules/devsecops-enterprise-pack.yaml) | Custom 12-rule Semgrep YAML pack (AppSec + K8s + CI/CD + AI deserialization) |
| [01-asvs-sast-triage.md](./references/01-asvs-sast-triage.md) | OWASP ASVS L1–L3 SAST triage, false-positive elimination, and SARIF workflow guide |
