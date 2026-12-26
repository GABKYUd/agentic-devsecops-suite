# Verification and assurance

The suite uses evidence levels, not universal security claims. A passed check only supports its measured property and environment. A test failure or unavailable runtime is a gap, not evidence of a secure system.

| Evidence level | Examples | What it establishes |
|---|---|---|
| Static review / hypothesis | SAST patterns, threat model | Candidate evidence, not exploitability or absence of flaws |
| Deterministic control tests | Authorization tests; MCP policy fixtures | Reproducible allow/deny behavior for tested inputs |
| Local integration | Real stdio MCP process; ephemeral HTTP detection replay | Components interact as intended in a synthetic local fixture |
| Native tool / disposable lab | Semgrep CLI, Syft/Trivy/Cosign, isolated kind cluster | Named tool and lab behaviors in the tested configuration |
| External, independently evaluated | Deployed LLM + actual transport/runner; SIEM, cloud or production assessment | Requires separate approved environment, labelled evidence and independent review |

## Run the supported checks

```bash
npm test
npm run test:authorization
npm run test:identity
npm run test:sandbox
npm run test:audit
npm run verify:integration
npm run redteam
npm run verify:siem
npm run self-audit
npm run assess -- --no-live
```

- `npm test` includes authorization, cryptographic JWT and policy tests and the existing master skill/fixture suite.
- `npm run test:identity` verifies real asymmetric signatures with ephemeral test keys and composes the verifier with MCP preflight. This does not establish any deployed identity provider, external token revocation or host enforcement.
- `npm run verify:integration` reports actual local tests for signed identity, fixed sandbox contract, authenticated audit and projected review signals. It does not run native Docker or any external service. See [integration verification](integration-verification.md).
- `npm run redteam` measures the **20 deterministic policy fixtures and 4 benign fixtures**, not attack success against a live LLM. The real stdio tools/list is compared to a repository-reviewed hash. A matching hash is integrity evidence relative to that expected value, not independent trust if both server and pin can be changed.
- `npm run verify:siem` executes a disposable local HTTP application and six labelled detection replays. It does not connect to a deployed Microsoft Sentinel/Sigma backend or measure production false-positive rates.
- `npm run assess` (or `npm run assess -- --no-live`) avoids live infrastructure verifiers by default, and explicitly does not elevate policy-fixture or local replay results to live agent/SIEM evidence. Only use `--live` after independent authorization for the lab and native integration harnesses; native tools require operator opt-in. Kubernetes verification now remains an external assurance gate, with no automatic cluster contact or mutations.
- The optional native tools require a controlled lab, suitable runtimes and separately reviewed prerequisites. Kubernetes assurance requires a separate operator-owned disposable environment. Running tests in an arbitrary administrator environment is not supported.

## Acceptance tests for the new controls

| Test area | Expected outcome |
|---|---|
| Evidence completeness | No authorization, validated claim or blocking manifest, even when every input is present |
| Scope and signature | Wrong exact action, finding, target, class, subject, audience, key or tampered receipt is rejected |
| Replay and expiration | Expired/future/overlong receipts are rejected; a previously consumed nonce is rejected by a fresh server process |
| Target and argument handling | Legacy execution fields, noncanonical/nonloopback destinations and credential-bearing URLs are denied |
| Filesystem | Unknown or invalid skill IDs and resolved paths outside the approved root are denied |
| Registry and identity | Missing trusted pin/adapter, duplicate tool names, policy metadata changes, caller claim objects and unverified tokens are rejected |
| JWT identity | Signature, key/algorithm/type, exact issuer/resource, client, signed session, expiry and scope failures deny; authenticated tokens cannot set human provenance |
| Privileged preflight | Trusted context and exact receipt binding required; no model-supplied origin override |
| Sandbox and audit | Fixed sandbox options, absent runtime denies without fallback; authenticated decision chain detects mutation and checkpointed truncation, denies on storage failure |
| Test integrity | Positive and negative checks both run; no third-party active probes or production data |

## Governance and next steps

Use protected main, required CI, review of security-critical code and the expected registry fingerprint, signed release provenance and independent verification where available. Enable branch protection manually or through authorized repository administration; this document does not enable it. Review changes on a dedicated branch and do not label tests as completed until the specific CI/runtime evidence is available. Never use a 0% fixture success rate as an assertion of universal security, compliance, staff-level capability or production readiness.
