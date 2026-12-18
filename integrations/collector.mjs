// Vendor-neutral authenticated batch handoff, not a vendor-specific SIEM.
// A receiver's acknowledgement is transport evidence, not alert verification.
import crypto from 'node:crypto';
import { configuredUrl, requestJson } from './transport.mjs';
import approval from '../.agents/mcp/approval.js';
import audit from '../.agents/mcp/audit-ledger.js';
import evidence from '../.agents/mcp/audit-evidence.js';
const { canonicalJson } = approval;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const exact = (x, names) => x && typeof x === 'object' && !Array.isArray(x) &&
  Object.keys(x).sort().join(',') === [...names].sort().join(',');
const hash = value => crypto.createHash('sha256').update(canonicalJson(value)).digest('hex');

export function makeCollectorBatch(events) {
  if (!Array.isArray(events) || events.length < 1 || events.length > 100) throw new Error('INVALID_COLLECTOR_BATCH');
  let previous = null;
  for (const event of events) {
    if (!exact(event, ['schema_version', 'ledger_id', 'sequence', 'timestamp_utc', 'event_id', 'event_type', 'decision', 'reason', 'registry_sha256']) ||
        event.schema_version !== 1 || typeof event.ledger_id !== 'string' || !UUID.test(event.ledger_id) ||
        !Number.isSafeInteger(event.sequence) || event.sequence < 1 ||
        typeof event.timestamp_utc !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(event.timestamp_utc) ||
        (previous && (event.ledger_id !== previous.ledger_id || event.sequence !== previous.sequence + 1)) ||
        !audit.isValidAuditEvent({ event_id: event.event_id, event_type: event.event_type,
          decision: event.decision, reason: event.reason, registry_sha256: event.registry_sha256 })) throw new Error('INVALID_COLLECTOR_EVENT');
    previous = event;
  }
  const body = { schema_version: 1, ledger_id: events[0].ledger_id,
    first_sequence: events[0].sequence, last_sequence: events.at(-1).sequence,
    events: JSON.parse(canonicalJson(events)) };
  if (Buffer.byteLength(canonicalJson(body)) > 64 * 1024) throw new Error('COLLECTOR_BATCH_TOO_LARGE');
  return { ...body, batch_sha256: hash(body) };
}
export function validateCollectorBatch(batch) {
  if (!exact(batch, ['schema_version', 'ledger_id', 'first_sequence', 'last_sequence', 'events', 'batch_sha256'])) return false;
  try { return canonicalJson(makeCollectorBatch(batch.events)) === canonicalJson(batch); } catch { return false; }
}

export function createCollectorClient({ endpoint, authSecret, ca } = {}) {
  configuredUrl(endpoint);
  if (typeof authSecret !== 'string' || !/^[A-Za-z0-9._~-]{16,256}$/.test(authSecret)) throw new Error('INVALID_COLLECTOR_CONFIGURATION');
  return async function exportCheckpoint(ledger, checkpoint, afterSequence = 0) {
    if (!Number.isSafeInteger(afterSequence) || afterSequence < 0 ||
        !checkpoint || !Number.isSafeInteger(checkpoint.sequence) || afterSequence >= checkpoint.sequence)
      throw new Error('INVALID_COLLECTOR_CURSOR');
    const projection = evidence.projectVerifiedAudit(ledger, checkpoint);
    const batch = makeCollectorBatch(projection.events.slice(afterSequence, afterSequence + 100));
    const receipt = await requestJson(endpoint, { ca, method: 'POST',
      headers: { Authorization: 'Bearer ' + authSecret, 'Content-Type': 'application/json' },
      body: canonicalJson(batch) });
    if (!exact(receipt, ['accepted', 'batch_sha256', 'last_sequence', 'event_count']) ||
        receipt.accepted !== true || receipt.batch_sha256 !== batch.batch_sha256 ||
        receipt.last_sequence !== batch.last_sequence || receipt.event_count !== batch.events.length)
      throw new Error('COLLECTOR_ACK_MISMATCH');
    return { evidence_type: 'authenticated_collector_receipt', ...receipt, external_siem_verified: false };
  };
}
