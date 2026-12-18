# Authorization model and migration guide

## Evidence is not authority

`evaluate_7_question_gate` checks whether seven candidate evidence fields are present. A complete submission is **READY_FOR_HUMAN_REVIEW**; an incomplete submission is **HYPOTHESIS**. Both are unverified, both grant no authorization, and neither emits a blocking or dismissed finding manifest. Supply a calibrated proposed severity alongside the original fields. A trusted reviewer must independently assess evidence and approve any pipeline decision.

The previous `PASSED_GATE`/automatically minted `approval_token` protocol is intentionally retired. Agents must not interpret a triage verdict or a skill proposal as consent.

## Operator-issued single-use plan receipt

The legacy MCP tool name `get_wsl_validation_probe` is retained for discovery compatibility. Its contract has changed: it accepts only `finding_id`, `vuln_class`, `target_url` and `approval_receipt`. The outcome is a review plan, never an executable command. Only canonical literal loopback HTTP(S) URLs are accepted (no DNS names, credential fields, query or fragment). Port and path must match exactly. Use an exact class identifier returned by `list_vulnerability_classes`. Old method, parameter, credential and token fields fail closed.

### Separate operator setup

An operator must have legitimate control of the lab and a trusted host/launcher. On a separately controlled machine, generate an Ed25519 key pair using your organization's key-management procedure. Never store the private key in this repository, agent workspace, environment visible to the agent, or CI logs. Supply only the public PEM to the trusted MCP launcher.

The launcher must set these variables outside model-controlled configuration:

| Configuration | Meaning |
|---|---|
| `DEVSECOPS_APPROVAL_PUBLIC_KEY` | Operator Ed25519 public key (PEM) |
| `DEVSECOPS_APPROVAL_SUBJECT` | Trusted principal for this local MCP process |
| `DEVSECOPS_APPROVAL_LEDGER_DIR` | Existing absolute, canonical, protected local directory for consumed receipts |

On POSIX, the ledger requires private permissions (e.g. 0700). On Windows the operator must enforce appropriate ACLs. Place it outside the repository and model-accessible filesystem. Do not use a shared, resettable or network-mounted ledger. Run a given principal's MCP processes against the same protected ledger; this is required for replay prevention. Missing or invalid setup denies approved plans while read-only knowledge tools remain available.

Create a plain request file in the operator-controlled workspace:

```json
{
  "finding_id": "FINDING-001",
  "vuln_class": "idor",
  "target_url": "http://127.0.0.1:8080/lab"
}
```

Review the file and invoke the interactive signing utility from the full suite on the trusted operator machine:

```bash
node tools/approve-validation-plan.mjs request.json /trusted/path/operator-private.pem local-reviewer
```

The tool displays the exact request and asks for explicit approval. It refuses non-interactive input. The subject must match the launcher configuration. Transfer only the resulting receipt to the agent for this exact request. A receipt is not permission for the agent to run any command or access the lab.

### Receipt format

The envelope contains `claims` and a base64url Ed25519 `signature`. Version 1 claims comprise: version, action, audience, subject, request_digest, issued_at, expires_at and nonce. The signature covers canonical key-sorted JSON. The request digest is SHA-256 over canonical JSON, with all request fields included. Timestamps are Unix milliseconds; maximum lifetime is five minutes. The nonce is a unique UUID.

The verifier compares the exact expected action and digest, trusted subject and audience, current time, signature and one-time consumption. It fails closed if the ledger is unavailable. On acceptance, only the digest, nonce, subject, audience, action and times are recorded; the signature and raw request are not returned or logged.

The plan response is `PLAN_APPROVED_NOT_EXECUTED` and explicitly reports `execution_authorized: false`, `executed: false`. The token is consumed before returning the plan; retries require fresh operator approval. Rejected or malformed requests never produce a plan.

## Reference remote preflight

The optional policy library requires an independently reviewed registry hash and a trusted transport adapter that verifies credentials and returns identity claims plus session/provenance context. The caller cannot supply trusted claim objects or choose its own source-trust status. Privileged/mutating preflight additionally needs an externally signed receipt bound to subject, resource, authenticated session, tool, exact arguments and registry digest.

The optional [JWT identity adapter](identity-integration.md) verifies access-token signatures and claims offline using operator-pinned public keys. It always returns external-data provenance and cannot enable privileged preflight. There is no built-in OAuth issuer, HTTP server, token introspection client, or runtime dispatcher. An integration must implement these independently and supply trusted context. Do not connect the operator signing key to the model.

## Limitations and recovery

A receipt is only as trustworthy as key custody and the trusted launcher. Ledger replay protection depends on the integrity of the local filesystem, clock and ledger retention. Keep records at least through receipt expiry plus an operational buffer; cleanup must be operator-managed. Do not restore old snapshots while valid receipts exist. Revoke/rotate keys using the trusted launcher and reject unconsumed old receipts. A denied, interrupted or lost response is not a reason to bypass approval.

The optional [audited preflight wrapper](audit-evidence.md) records minimal allowed/denied policy decisions and refuses to grant an allow result if the configured audit ledger cannot durably append. It still returns a preflight decision, not execution.
