// B2 step 3 test fixture: replay-shaped state (built directly, as eligibility.test.mjs does) and the real owner-private files
// of two finished operations in an attempt directory: OP, dispatched and consumed (attempt + report + request), and LAPSED,
// closed without dispatch (request only). The state is a pure function of `storage`'s path-independent constants, so a
// crash worker process rebuilds exactly the same state.
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { hash } from '../../dist/data.js';
import { dispatchPaths } from '../../dist/dispatch-files.js';

export const H = (c) => '0x' + c.repeat(64);
export const HISTORY = H('a'), STORAGE_ID = H('5'), OTHER_STORAGE_ID = H('6'), SLOT = 'attempts', GENERATION = H('7');
export const OP = 'mcp:' + '1'.repeat(64), LAPSED = 'mcp:' + '2'.repeat(64);
export const stemOf = (op) => op.slice(op.indexOf(':') + 1);
const terms = (op) => ({ tool: 'create_ticket', arguments: { title: `for ${op.slice(-4)}` } });
export const TERMS = { [OP]: hash(terms(OP)), [LAPSED]: hash(terms(LAPSED)) };
const identity = (op) => ({ idempotencyKey: H(op === OP ? 'c' : 'd'), submissionFingerprint: H(op === OP ? 'e' : 'f') });

const write = (path, value) => writeFileSync(path, typeof value === 'string' ? value : JSON.stringify(value), { mode: 0o600, flag: 'wx' });
/** The files the gateway leaves for the two finished operations; returns OP's canonical report digest. */
export function writeFamilies(storage) {
  for (const op of [OP, LAPSED]) {
    write(join(storage, `${stemOf(op)}.request-${TERMS[op].slice(2)}.json`), { version: 'irontrellis-mcp-dispatch-request/1', operationId: op, termsCommitment: TERMS[op], role: 'r', tenure: 't', upstream: 'u', terms: terms(op) });
  }
  const p = dispatchPaths(storage, OP), attempt = { version: 'irontrellis-mcp-attempt/1', identity: identity(OP), terms: terms(OP) };
  write(p.attempt, attempt);
  const report = { version: 'irontrellis-mcp-response/1', attemptDigest: hash(attempt), identity: attempt.identity, result: { isError: false, content: [{ type: 'text', text: 'ok' }] } };
  write(p.report, report);
  return hash(report);
}
/** A private attempt directory with both families. */
export function storageWithFamilies(root) {
  const storage = join(root, 'storage'); mkdirSync(storage, { mode: 0o700 });
  const digest = writeFamilies(storage);
  return { storage, digest };
}
/** Replay-shaped state: the slot bound to STORAGE_ID at position 1; OP admitted at 3 and consumed at 5; LAPSED admitted at 4, lapsed at 6. */
export function stateFor(digest, { lapseLater = false } = {}) {
  const ev = (id, type, data = {}, timestamp = 1000) => ({ id, type, data, timestamp });
  const events = [ev('event:g', 'DEPLOYMENT_INITIALIZED'), ev('event:sg', 'STORAGE_GENERATION_ADVANCED', { slot: SLOT, storageId: STORAGE_ID, generationId: GENERATION }),
    ev('event:x', 'AGENT_CREATED'), ev('event:admit1', 'TRANSACTION_INTENT_ADMITTED', { intentId: OP }), ev('event:admit2', 'TRANSACTION_INTENT_ADMITTED', { intentId: LAPSED }),
    ev('event:consume', 'TRANSACTION_INTENT_CONSUMED', { intentId: OP, status: 'SUBMITTED' }), ev('event:lapse', 'ADMISSION_LAPSE_RECORDED', { intentId: LAPSED })];
  const head = (position) => ({ hash: H(String(position % 10)), position, canonicalTime: 1000 });
  const admission = (op, position) => ({ intentId: op, admissionEventId: events[position].id, admissionEventPosition: position, admissionHead: head(position - 1), adapterIdentity: identity(op) });
  return {
    events, eventHistoryHashes: events.map((_, i) => (i === 0 ? HISTORY : H(String(i)))), head: { hash: H('6'), position: 6, canonicalTime: 1000 },
    genesis: { domain: { protocol: 'irontrellis', version: '1', deploymentId: 'deployment:pack' } }, hashAlgorithm: 'sha256',
    intentAdmissions: new Map([[OP, admission(OP, 3)], [LAPSED, admission(LAPSED, 4)]]),
    intentDeclarations: new Map([[OP, { data: { termsCommitment: TERMS[OP] } }], [LAPSED, { data: { termsCommitment: TERMS[LAPSED] } }]]),
    intentConsumptions: new Map([[OP, { intentId: OP, eventId: 'event:consume', eventPosition: 5,
      acknowledgment: { result: { kind: 'REMOTE_SERVICE_REPORTED', reportDigest: { algorithm: 'sha256', value: digest } } } }]]),
    admissionLapses: lapseLater ? new Map() : new Map([[LAPSED, { intentId: LAPSED, eventId: 'event:lapse', position: 6 }]]),
    intentOutcomeStates: new Map(), recordRetentions: new Map(),
  };
}
/** The pack context for `storage` and `state`; `lease` may throw to show nothing is written without the lease. */
export const contextFor = (storage, state, lease = () => {}) => ({ storage, state, historyId: HISTORY, slot: SLOT, storageId: STORAGE_ID, assertLease: lease });
