# End-to-end verification and rollout

## Local release gate (no services required)

From the repository root:

```bash
npm test
npm run verify:integration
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

## Review protocol

1. Verify the exact commit and reviewed registry fingerprint. Run local CI with the test commands above.
2. Keep beginner mode read-only; enable optional trusted host components only for approved integrations.
3. Define a written staging scope, named reviewer, permitted synthetic data, maximum duration and stop conditions. Keep operator credentials and signing material outside the agent.
4. Execute one separately approved integration at a time. Record actual run ID, tested component versions, non-sensitive expected/observed results and gaps. A missing runtime or permission is **NOT VERIFIED**, not a pass.
5. Independently review runtime and SIEM evidence. Keep unverified controls marked pending and avoid claims of enterprise compliance, full sandbox security, universal absence of vulnerabilities or live-model ASR derived from deterministic inputs.
6. Require review and successful CI before merging changes to the trusted policy, registry, worker or audit schema.

There is deliberately no automated third-party testing, model API call, SIEM upload or production configuration in this suite by default. No external account, credential, or endpoint was used to implement this phase.
