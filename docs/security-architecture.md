# Security architecture and control contract

**Status:** implemented controls and explicitly stated gaps for the security-hardening release candidate. This is not a security certification.

The Agentic DevSecOps Suite helps developers of all experience levels reason about security. Read-only inspection and educational guidance are the default. The suite treats a model, repository text, scanner output, and tool results as potentially influenced by an adversary. **Evidence completeness is not proof of a finding, and a validated finding is not permission to execute an operation.**

## System boundary

```mermaid
flowchart TD
    A[Agent and untrusted evidence] --> B[Read-only 7-question triage]
    B --> C[Human evidence review]
    C --> D[Independent operator approval]
    D --> E[Signature and exact request verification]
    E --> F[Atomic one-time receipt ledger]
    F --> G[Read-only local lab validation plan]
    G -. separate execution authorization .-> H[Externally isolated lab / human runner]
    H --> I[Redacted evidence and regression review]
    I --> J[AppSec and detection decisions]
```

The stdio MCP server is a knowledge service and planner. It does not execute a command, make a target request, modify a cluster, or grant a runtime capability to other tools. The policy preflight reference library is separate; it accepts a trusted host's authentication adapter and reviewed registry fingerprint, but does not implement a network transport or dispatch tools. An agent with independent terminal access can bypass the planner entirely: the host's permissions and sandbox remain mandatory.

## Trust boundaries and responsibilities

| Domain | Trusted component | Untrusted input | Enforcement |
|---|---|---|---|
| Evidence | Reviewer and reproducible evidence | Model assertions, logs, source, scanner text | Explicit triage state; independent review |
| Plan authorization | Operator-held Ed25519 key; trusted launcher identity and public key | Every tool argument and receipt | Signature, identity, audience, action, digest, expiry |
| Replay control | Operator-provisioned protected ledger | Client receipt nonce | Atomic exclusive file creation, file sync |
| Tool metadata | Reviewed expected full registry hash | Tool definitions and caller metadata | Canonical hash, immutable registry copies |
| Remote identity | Trusted authentication adapter with operator-pinned issuer keys | Raw credential and caller-supplied claims | Fail closed without adapter; optional narrow JWT signature and issuer/audience/client/time/scope verifier |
| Execution | Host-enforced OS/container/VM policies | Commands, paths, URLs, untrusted project code | **Not provided by the MCP planner**; optional fixed data-only container runner, native verification required |
| Detection | Reviewer, actual labelled telemetry | Heuristic matches and self-reported results | Local integration fixtures; external SIEM verification pending |

## Control catalogue

| ID | Requirement | Status in this candidate | Acceptance evidence |
|---|---|---|---|
| EVD-01 | Claim completeness never grants authorization or confirmed status | Implemented | Evidence triage tests |
| AUTH-01 | Receipts bound to exact action, request, subject, audience | Implemented | Mismatch and invalid-signature tests |
| AUTH-02 | Five-minute maximum expiry; single-use nonce across process restarts | Implemented with protected ledger prerequisite | Expiry and replay tests |
| AUTH-03 | Independent operator authority, no agent-accessible signer | Verifier implemented; key custody is host responsibility | Interactive signing tool refuses unattended use; key separation review |
| EXEC-01 | Deny by default, isolate network and redirect/DNS resolution | Planner does not perform network I/O; optional fixed Docker runner requests no network and verifies loopback-only; native evidence pending | Loopback target metadata tests; external sandbox acceptance outstanding |
| EXEC-02 | Prevent arbitrary file access and enforce filesystem isolation | Knowledge root/skill path checks and preflight realpath checks; optional fixed runner requests read-only root, no host mounts; native evidence pending | Unknown skill and symlink tests |
| EXEC-03 | No untrusted shell command synthesis or execution | Implemented for MCP planner | Legacy field rejection and response-shape tests |
| MCP-01 | Independently authenticated identity and immutable trusted tool registry | Reference preflight and offline JWT verifier implemented; external IdP and transport pending | Pinned asymmetric signature, claim, metadata mutation and duplicate tests |
| MCP-02 | Constrained argument validation and human approval of privileged preflight | Implemented for supported flat schema subset | Unknown field, origin, argument binding tests |
| AUDIT-01 | Record consumed receipt with minimal evidence | Receipt ledger plus optional HMAC-chained minimal preflight decision audit; external sink/checkpoint custody pending | Ledger content/replay, authenticated audit chain, checkpoint and outage tests |
| ASSURE-01 | Do not equate fixture pass rate to real-world assurance | Implemented in harness/report wording | [Verification and assurance](verification-assurance.md) |

## Operating modes

- **Beginner (default):** inspect authorized code; explain findings; propose patches and tests for review. No approval key, execution, network access, or write permission should be granted merely to start.
- **Practitioner:** use the separate operator approval procedure to review a bounded local lab plan. A human-controlled isolated runner needs its own explicit execution authorization.
- **Advanced:** configure the optional [offline JWT identity adapter](identity-integration.md) or another independently reviewed verifier, reviewed tool metadata, host policy and external evidence pipeline, using the [fixed sandbox runner](sandbox-execution.md) and [audit chain](audit-evidence.md) as optional reference components. Do not expose the reference preflight unchanged as an HTTP MCP server.

These are capability boundaries, not user expertise tiers. More expertise does not exempt the operator from authorization, evidence or isolation requirements.

## Related documents

- [Threat model](threat-model.md)
- [Authorization model and migration](authorization-model.md)
- [Execution boundaries](execution-boundaries.md)
- [Verification and assurance](verification-assurance.md)
- [Trusted identity integration](identity-integration.md)
- [Host sandbox execution](sandbox-execution.md)
- [Audit decision evidence](audit-evidence.md)
- [Integration verification](integration-verification.md)
