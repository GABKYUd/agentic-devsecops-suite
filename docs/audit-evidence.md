# Audit decision ledger and verified evidence

The optional [audit ledger](../.agents/mcp/audit-ledger.js) wraps reference MCP preflight decisions without recording access tokens, approval receipts, tool arguments, raw output, or principal identifiers. The default stdio knowledge service remains unchanged.

## Enforcement and threat boundary

A trusted host constructs `createAuditedPreflight({ proxy, ledger, checkpoint })` around its already configured reference preflight. Each decision creates a fixed-schema event containing a random event ID, registry digest, allow/deny result and enumerated reason. The ledger serializes writers through an exclusive local lock, checks the authenticated chain and durably appends each entry. It denies authorization if the audit append fails. A previously consumed approval receipt may remain consumed if audit storage fails; request a fresh independently approved receipt, never retry the old one.

Each record contains its ledger ID, monotonic sequence, UTC timestamp, previous authentication tag and event. HMAC-SHA-256 covers canonical JSON of the record. Chain verification detects modified, reordered or malformed records. A separately retained checkpoint (ledger ID, sequence, head tag) detects truncation up to that checkpoint. A compromised host/key can forge evidence, and uncheckpointed suffix deletion cannot be detected by local evidence alone.

## Trusted operator setup

Use a POSIX host with a private, canonical local ledger directory owned by the trusted service (0700). Entries are 0600. The ledger does not support Windows ACL verification, shared/network filesystems, multi-host coordination or unlimited retention. Provide a randomly generated HMAC key (32–64 bytes) from protected host key custody. Never expose it to the model or source repository. Assign a unique stable UUID to this ledger; use the same ID and key across restarts.

Illustrative integration inside a trusted host (the proxy is configured separately; no sample secret is supplied):

```js
const { createAuditLedger, createAuditedPreflight } = require('./.agents/mcp/audit-ledger.js');
const { projectVerifiedAudit } = require('./.agents/mcp/audit-evidence.js');

// directory, ledgerId, key and lastCheckpoint are provisioned by the trusted host.
// Never allow request/model inputs to choose these values.
const ledger = createAuditLedger({ directory, ledgerId, key });
const audited = createAuditedPreflight({ proxy, ledger, checkpoint: lastCheckpoint });
// Evaluate only the reviewed preflight through audited.evaluateCall(request).
// Retain audited.checkpoint independently after every durable append.
// A checkpoint is public integrity metadata, not a substitute for key custody.
const projection = projectVerifiedAudit(ledger, audited.checkpoint);
```

Store checkpoints in an independent protected destination with authenticated access; never silently reset them. The verified projection exports only the prefix covered by the supplied checkpoint. It strips HMACs and private inputs and produces explicit local review signals. A supplied ledger object, checkpoint and network exporter must be controlled by the host, not caller input.

A locked, corrupt, full (4 MiB), inaccessible or unsafe ledger is a service blocker, not evidence of a secure system. Stop and alert the operator through a separate trusted monitoring channel. Do not automatically remove a stale lock, repair, truncate or recreate a ledger. Only a trusted operator can recover it after confirming no writer is active, preserving evidence and verifying the external checkpoint. For rotation, checkpoint and archive the verified old ledger to a protected destination, then provision a new ledger ID and key; do not mix epochs.

## Local detection evidence

The [verified projection](../.agents/mcp/audit-evidence.js) maps selected authentication, authorization and trust-policy denials to review signals. The [experimental Sigma rule](../detections/mcp-policy-denial.yml) provides normalized fields for a SIEM engineer to adapt; it is not a confirmed attack alert or validated external Sigma conversion. Legitimate expiration and scope errors can produce signals, so tune thresholds and context in a separately approved staging SIEM. Do not send tokens or production data to validate a rule.

Run `npm run test:audit` and `npm run verify:integration`. They use ephemeral directories, keys, synthetic tokens and local projections. They do not send events to an external service. The integration test covers a valid request, authentication denial, privilege denial, missing scope and post-checkpoint/tampered records.

The optional [authenticated collector client and disposable lab](live-integration-lab.md) additionally verify HTTPS transport, strict batch acknowledgement and durable local receiver readback. They do not independently verify a vendor SIEM alert or external retention.

## Remaining production work

External checkpoint retention, durable remote ingestion, key revocation/rotation, alerting on audit outages, persistence and retention policy, privacy review, operational availability and independent audit testing remain deployment responsibilities. The HMAC chain is not a digital signature or third-party attestation.
