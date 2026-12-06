# OWASP ASVS SAST Triage & SARIF Workflow

## 1. Enterprise SAST Principles (NIST SSDF PW.7 / OWASP ASVS)
- **Active vs Test Path Isolation:** Separate production source matches (`is_test: false`) from unit/security test suites (`is_test: true`) so security tests containing intentional attack strings never trigger false-positive build failures.
- **Hypothesis -> Validated:** Static matches are `Hypothesis` until source-to-sink reachability AND absence of neutralizing guards (parameterization, allowlists, WAF/RASP, DOMPurify) are confirmed.
- **SARIF 2.1.0 Interoperability:** Export standardized SARIF 2.1.0 so findings integrate directly with GitHub Code Scanning, DefectDojo, and the `devsecops-pipeline-automation` 7-Question Gate script.

## 2. False-Positive Suppression Checklist
1. Confirm user-controlled data actually reaches the flagged sink (not a hardcoded constant or build script path).
2. Check for framework auto-neutralization (React JSX text escaping, ORM prepared statements, safe `execFile` argument arrays).
3. For C/C++ audio/DSP code (`SAST-CPP-01`), verify whether bounded alternatives (`snprintf`, `std::string`, `strncpy` with explicit NUL termination) are used.
