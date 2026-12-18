# Threat model — the suite itself

## Assets and assumptions

Protect the legitimacy of findings, operator signing keys, authorized target scope, receipt ledger, tool registry, test data, credentials and the integrity of code/CI. An adversary may influence the coding agent, repository text, tool arguments, or network responses. Treat internal addresses, a model's claims and GitHub repository access as insufficient proof of an engagement's authorization.

Assumptions: an operator controls the trusted launcher and signing key outside the agent's access; the protected ledger is local and persistent; the underlying repository and executable runtime are reviewed; the trusted transport authenticates callers before it supplies context to the reference library. An attacker with the same privileged host access as the operator can undermine these assumptions.

## STRIDE threat register

| ID | Threat | Boundary / impact | Current mitigation | Residual risk |
|---|---|---|---|---|
| T01 | Spoofed reviewer or token claims | Agency, authorization | External receipt signature verification; pinned-key access-token verifier and explicit issuer/resource/client/scope | Adapter/issuer key compromise, stolen bearer token until expiry with offline verifier; online introspection race/issuer compromise |
| T02 | Evidence fabricated by model | Finding integrity; incorrect pipeline decisions | Completeness only, no blocking/dismissed manifest or issued token | Human review quality |
| T03 | Approval reused or changed | Scope, target, action | Digest binding, short expiry, exclusive durable nonce ledger | Ledger deletion/rollback, clock or host compromise |
| T04 | Tool metadata tampered with | Privilege escalation | Full registry canonical fingerprint, immutable clone, independent expected pin | If attacker can replace trusted pin and runtime, both may be compromised |
| T05 | Command/argument injection | Host integrity | MCP generates no command; preflight restricts supported typed arguments | Uncontrolled terminal or third-party tools |
| T06 | Unapproved network request or metadata access | Confidentiality, authorization | Literal loopback plan metadata; no MCP network I/O; HTTPS exact allowlist in preflight | DNS, redirects, network namespace and egress are host controls |
| T07 | Filesystem traversal or symbolic link | Credentials, project data | Read-only knowledge root check and realpath checks | TOCTOU, mounts and concurrent filesystem mutation require OS isolation |
| T08 | Inadequate logging or secret exposure | Repudiation, data leakage | Minimal receipt and optional authenticated preflight decision log, no raw credentials; basic DLP | Remote durable evidence storage, independent checkpoints and host key custody pending; DLP is not comprehensive |
| T09 | Exhausted process/session resources | Availability | Request and argument size gates, bounded preflight session capacity | Stdio buffers a line before checking size; host resource limits needed |
| T10 | Supply-chain or CI tampering | Whole suite | SHA-pinned CI actions, regression tests, reviewed changes | Branch protection and signed release/provenance are owner configuration |
| T12 | Token substitution or attacker-selected trust anchor | Identity and privilege | Explicit access-token type, configured algorithm and key ID, exact resource, no token-controlled key discovery, bounded lifetime | Operator configuration integrity, optional online pinned discovery/introspection verified in disposable TLS lab; provider compatibility remains external |
| T13 | Confuse authenticated caller with human instruction | Privilege | JWT adapter always returns external-data provenance, so privileged/mutating preflight denies | Trusted human provenance requires separate host enforcement |
| T14 | Sandbox configuration downgraded or missing | Host integrity, confidentiality | Fixed image ID, no-network/unprivileged/read-only container policy, runtime checks and no fallback | Native CI gate configured; exact successful run required; daemon/kernel/image trust; no arbitrary code support |
| T15 | Audit deletion or storage outage | Repudiation and policy integrity | HMAC chain, protected storage, exclusive lock and independent checkpoint; audited preflight fails closed | Uncheckpointed suffix deletion, key compromise and external outage alerts require host controls |
| T16 | Trust attacker-controlled discovery, response or receiver acknowledgement | Identity, audit | Configured same-origin HTTPS endpoints, SPKI pins, exact claims/acknowledgements, bounded strict JSON transport | Trusted DNS/CA/config, external retention and provider semantics require deployment review |
| T17 | Model output proposed as authority or user data sent to API | Privilege, privacy | Explicit model/agent selection and operator approval; fixed synthetic requests; independent policy preflight, no dispatch | Actual production agent wiring and provider data policy require separate validation |
| T11 | Misleading assurance | Unsafe deployment decisions | Explicit fixture vs runtime vs external evidence distinctions | No independent attestation or production validation yet |

## Safe testing

Use synthetic data and owned disposable local fixtures only. Regression tests must verify positive and negative cases without contacting external targets, disclosing secrets, changing production state, or exercising destructive actions. Any additional active validation must be separately scoped, authorized and executed by a trusted operator.

Review this model after new capabilities, dependency changes, privilege changes, new tool metadata or changes in deployment topology. Record changes in the associated control and test.
