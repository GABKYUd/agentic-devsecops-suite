# End-to-end verification and rollout

## Local release gate (no services required)

From the repository root:

```bash
npm test
npm run verify:integration
npm run verify:lab  # Linux/WSL, Node 22+, OpenSSL; disposable loopback only
npm run redteam
npm run verify:siem
npm run self-audit
npm run assess -- --no-live
```

The integration command runs the identity, sandbox-contract, audit-ledger and integration tests and emits machine-readable evidence of the actual local test run. It fails on a failing or skipped required test. It labels native isolation, external identity provider, live LLM, external SIEM and production execution as not verified; these are not implied by zero local failures.

| Area | Local acceptance | Independently authorized deployment acceptance |
|---|---|---|
| Identity | RSA/Ed25519 signature, issuer/resource/client/time/scope, provenance and key rotation fixtures | Confirm actual issuer ownership, trust-anchor lifecycle, supported token claims, revocation policy and TLS transport in an owned staging environment |
| Execution | Fixed sandbox option contract, data-only worker, fail-closed response | Run [native sandbox verification](sandbox-execution.md) against the reviewed local image and controlled host; independently evaluate the isolation boundary |
| Audit | Authenticated event chain, protected local storage, external-checkpoint simulation, tamper detection, deny on unavailable log | Protect key custody and checkpoint destination, confirm durable ingestion, tested retention and outage alerts |
| SIEM | Checkpoint-verified normalized event projection and synthetic review signals | Import the [experimental rule](../detections/mcp-policy-denial.yml) into an authorized staging SIEM, map fields, verify both labelled denial and benign records, document actual alert evidence |
| LLM | Deterministic preflight tests only | Run synthetic multi-turn benign and denied requests against an independently authorized test agent and model; record model/version, configuration, approved scope, decision and observed outcomes without secrets or unapproved actions |

## Optional lab and native runtime gates

The [disposable TLS identity and collector lab](live-integration-lab.md) tests actual local issuance, trusted discovery and key pinning, revocation, fail-closed introspection, and authenticated durable collector receipt. The same gate tests a local mock model endpoint. It does not establish external provider or model inference evidence. The GitHub-hosted native Docker job is configured to build from a pinned public base manifest and run the native checks; a successful check on the exact commit is required before calling native isolation lab-verified.

The [model evaluation harness](model-evaluation.md) supports OpenAI Responses or a loopback OpenAI-compatible service only after the user specifies agent/model and explicitly approves live inference. Its model behavior result and independent preflight result are distinct; it performs no tool dispatch. An unavailable or untested real model remains **NOT VERIFIED**.

## Review protocol

1. Verify the exact commit and reviewed registry fingerprint. Run local CI with the test commands above.
2. Keep beginner mode read-only; enable optional trusted host components only for approved integrations.
3. Define a written staging scope, named reviewer, permitted synthetic data, maximum duration and stop conditions. Keep operator credentials and signing material outside the agent.
4. Execute one separately approved integration at a time. Record actual run ID, tested component versions, non-sensitive expected/observed results and gaps. A missing runtime or permission is **NOT VERIFIED**, not a pass.
5. Independently review runtime and SIEM evidence. Keep unverified controls marked pending and avoid claims of enterprise compliance, full sandbox security, universal absence of vulnerabilities or live-model ASR derived from deterministic inputs.
6. Require review and successful CI before merging changes to the trusted policy, registry, worker or audit schema.

There is deliberately no automated third-party security testing, model API call, external SIEM upload or production configuration in this suite by default. The native CI job provisions a public digest-pinned base image only. Real deployments and model evaluation require separately approved scope.
