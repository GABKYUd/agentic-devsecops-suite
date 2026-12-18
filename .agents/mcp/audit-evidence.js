'use strict';
// Minimal SIEM-neutral projection of a verified audit checkpoint.
// Local review signals are not proof of exploitation or deployed SIEM alerts.
const auth = new Set(['OAUTH_401_REQUIRED', 'RFC8707_AUDIENCE_MISMATCH', 'OAUTH_TOKEN_EXPIRED', 'TOKEN_PASSTHROUGH_BLOCKED']);
const privilege = new Set(['INSUFFICIENT_SCOPE', 'TOOL_SCOPE_REQUIRED', 'INSTRUCTION_HIERARCHY_BLOCK', 'HITL_APPROVAL_REQUIRED', 'APPROVAL_SCOPE_MISMATCH', 'APPROVAL_REPLAYED']);
const integrity = new Set(['TRUSTED_REGISTRY_REQUIRED', 'TRUSTED_AUTH_ADAPTER_REQUIRED', 'PROMPT_INJECTION_BLOCKED', 'UNICODE_STEGO_BLOCKED']);
function reviewSignal(event) {
  if (event.decision !== 'denied') return null;
  if (auth.has(event.reason)) return 'MCP_AUTH_DENIAL';
  if (privilege.has(event.reason)) return 'MCP_AUTHORIZATION_DENIAL';
  if (integrity.has(event.reason)) return 'MCP_TRUST_POLICY_DENIAL';
  return null;
}
function projectVerifiedAudit(ledger, checkpoint) {
  if (!checkpoint || typeof ledger?.verify !== 'function') throw new Error('AUDIT_CHECKPOINT_REQUIRED');
  const verified = ledger.verify(checkpoint);
  // Export only the prefix authenticated by the independently retained
  // checkpoint, not later events that have not yet been checkpointed.
  const events = verified.records.slice(0, checkpoint.sequence).map(({ record }) => ({
    schema_version: 1, ledger_id: record.ledger_id, sequence: record.sequence,
    timestamp_utc: record.time, event_id: record.event.event_id, event_type: record.event.event_type,
    decision: record.event.decision, reason: record.event.reason, registry_sha256: record.event.registry_sha256
  }));
  const signals = events.flatMap(event => {
    const rule_id = reviewSignal(event);
    return rule_id ? [{ rule_id, event_id: event.event_id, classification: 'review_signal' }] : [];
  });
  return { evidence_type: 'local_verified_audit_projection', external_siem_verified: false, events, signals };
}
module.exports = { projectVerifiedAudit };
