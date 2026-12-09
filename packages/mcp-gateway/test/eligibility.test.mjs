// B2 step 2 eligibility (B2-STEP2-ELIGIBILITY-01; Astra-Sec 20261110T162553Z, the tagged final reference). Replay state is
// built directly with the records core replay produces (intentAdmissions, intentConsumptions, admissionLapses,
// intentOutcomeStates, events), so each rule is checked on its own; the files are real, owner-private and hashed the way the
// gateway hashes them. Covered: the canonical report binding under a key reordering, both lapse event types, cross-tag and
// cross-reference substitution, a mismatched marker tuple, a simulator FAILED, and the two-link permit crash state.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { linkSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { hash } from '../dist/data.js';
import { dispatchPaths, liveAttempt } from '../dist/dispatch-files.js';
import { createAmbiguousStop } from '../dist/stopping-files.js';
import { checkFinalReference, eligibility, finalReference } from '../dist/eligibility.js';
import { tracked } from './support/tmp.mjs';

const H = (c) => '0x' + c.repeat(64);
const OP = 'mcp:' + '1'.repeat(64), OTHER = 'mcp:' + '2'.repeat(64), HISTORY = H('a');
const admissionHead = { hash: H('b'), position: 3, canonicalTime: 1000 };
const admission = { admissionEventId: 'event:admit', admissionHead };
const sha = (b) => '0x' + createHash('sha256').update(b).digest('hex');

function storage(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), 'eligibility-'))));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const s = join(root, 'storage'); mkdirSync(s, { mode: 0o700 });
  return s;
}
const write = (path, value) => writeFileSync(path, typeof value === 'string' ? value : JSON.stringify(value), { mode: 0o600, flag: 'wx' });

/** Replay-shaped state: events by position, and the maps replay fills. */
function state({ consumption, lapse, failed } = {}) {
  const events = [{ id: 'event:g', type: 'GENESIS', data: {} }, {}, {}, { id: 'event:admit', type: 'TRANSACTION_INTENT_ADMITTED', data: { intentId: OP } }];
  const s = { events, intentAdmissions: new Map([[OP, admission]]), intentConsumptions: new Map(), admissionLapses: new Map(), intentOutcomeStates: new Map() };
  if (consumption) {
    events[5] = { id: 'event:consume', type: 'TRANSACTION_INTENT_CONSUMED', data: { intentId: OP, status: consumption.status ?? 'SUBMITTED' } };
    s.intentConsumptions.set(OP, { intentId: OP, eventId: 'event:consume', eventPosition: 5,
      acknowledgment: { result: { kind: 'REMOTE_SERVICE_REPORTED', reportDigest: { algorithm: 'sha256', value: consumption.digest } } } });
  }
  if (lapse) {
    events[6] = lapse === 'OUTCOME'
      ? { id: 'event:lapse', type: 'TRANSACTION_OUTCOME_RECORDED', data: { intentId: OP, status: 'NOT_DISPATCHED_AUTHORITY_LAPSED' } }
      : { id: 'event:lapse', type: 'ADMISSION_LAPSE_RECORDED', data: { intentId: OP } };
    s.admissionLapses.set(OP, { intentId: OP, eventId: 'event:lapse', position: 6 });
  }
  if (failed) s.intentOutcomeStates.set(OP, { terminal: { status: 'FAILED' } });
  return s;
}
/** The attempt and report files the gateway writes for a dispatched call; returns the canonical report digest. */
function dispatched(dir) {
  const p = dispatchPaths(dir, OP), attempt = { version: 'irontrellis-mcp-attempt/1', identity: { operationVersion: 'v', idempotencyKey: H('c') }, terms: { a: 1 } };
  write(p.attempt, attempt);
  const report = { version: 'irontrellis-mcp-response/1', attemptDigest: hash(attempt), identity: attempt.identity, result: { isError: false, content: [{ type: 'text', text: 'ok' }] } };
  write(p.report, report);
  return { digest: hash(report), report, paths: p };
}

test('a consumption is eligible with its canonical report digest; a key reordering changes the bytes, not the binding', (t) => {
  const dir = storage(t), { digest, report, paths } = dispatched(dir), s = state({ consumption: { digest } });
  const r = eligibility(s, dir, OP, HISTORY);
  assert.deepEqual(r, { eligible: true, final: { kind: 'CONSUMPTION', eventId: 'event:consume', position: 5, status: 'SUBMITTED' }, reportDigest: digest });
  const before = sha(readFileSync(paths.report));
  rmSync(paths.report);
  const { result, identity, attemptDigest, version } = report; // the same report with its keys in another order
  write(paths.report, { result, identity, attemptDigest, version });
  assert.notEqual(sha(readFileSync(paths.report)), before, 'the byte SHA-256 changed');
  assert.equal(eligibility(s, dir, OP, HISTORY).eligible, true, 'the canonical binding still holds');
});

test('a report whose canonical digest is not the consumption\'s, or whose attempt digest is wrong, is not eligible', (t) => {
  const dir = storage(t), { digest, report, paths } = dispatched(dir);
  assert.deepEqual(eligibility(state({ consumption: { digest: H('9') } }), dir, OP, HISTORY), { eligible: false, reason: 'REPORT_DIGEST_MISMATCH' });
  rmSync(paths.report);
  const bad = { ...report, attemptDigest: H('8') };
  write(paths.report, bad);
  assert.deepEqual(eligibility(state({ consumption: { digest: hash(bad) } }), dir, OP, HISTORY), { eligible: false, reason: 'ATTEMPT_MISMATCH' });
  assert.equal(digest !== hash(bad), true);
});

test('both lapse event types make an operation no-dispatch-final; an attempt beside a lapse is not eligible', (t) => {
  for (const kind of ['OUTCOME', 'OWNER']) {
    const dir = storage(t), s = state({ lapse: kind });
    assert.deepEqual(eligibility(s, dir, OP, HISTORY), { eligible: true, final: { kind: 'ADMISSION_LAPSE', eventId: 'event:lapse', position: 6 }, reportDigest: null }, kind);
    write(dispatchPaths(dir, OP).attempt, '{}');
    assert.deepEqual(eligibility(s, dir, OP, HISTORY), { eligible: false, reason: 'LAPSE_WITH_ATTEMPT' }, kind);
  }
  // Any other outcome type at the lapse's position is not a lapse.
  const s = state({ lapse: 'OUTCOME' }); s.events[6] = { ...s.events[6], data: { intentId: OP, status: 'CONFIRMED' } };
  assert.equal(finalReference(s, OP), undefined);
});

test('the reference is re-derived and must match exactly: no cross-tag, cross-operation, moved or renamed substitution', (t) => {
  const consumed = state({ consumption: { digest: H('1') } }), lapsed = state({ lapse: 'OWNER' });
  const cref = finalReference(consumed, OP), lref = finalReference(lapsed, OP);
  assert.equal(checkFinalReference(consumed, OP, cref), true);
  assert.equal(checkFinalReference(lapsed, OP, lref), true);
  assert.equal(checkFinalReference(consumed, OP, lref), false, 'a lapse reference does not satisfy a consumed operation');
  assert.equal(checkFinalReference(lapsed, OP, cref), false, 'a consumption reference does not satisfy a lapsed operation');
  assert.equal(checkFinalReference(lapsed, OP, { kind: 'CONSUMPTION', eventId: lref.eventId, position: lref.position, status: 'SUBMITTED' }), false, 'same id and position, other tag');
  assert.equal(checkFinalReference(consumed, OP, { ...cref, position: 6 }), false, 'moved');
  assert.equal(checkFinalReference(consumed, OP, { ...cref, eventId: 'event:other' }), false, 'renamed');
  assert.equal(checkFinalReference(consumed, OTHER, cref), false, 'another operation');
  // A consumption not SUBMITTED, or both closures at once, has no reference.
  assert.equal(finalReference(state({ consumption: { digest: H('1'), status: 'RETRY' } }), OP), undefined);
  const both = state({ consumption: { digest: H('1') }, lapse: 'OWNER' });
  assert.equal(finalReference(both, OP), undefined);
});

test('a stop marker packs with a lapse only when its history and admission tuple match exactly', (t) => {
  const marker = (dir, patch = {}) => createAmbiguousStop(dir, { version: 'irontrellis-mcp-ambiguous/1', operationId: OP, historyId: HISTORY,
    admissionEventId: admission.admissionEventId, admissionHead, reason: 'ACCOUNTING_OR_AUTHORITY_UNAVAILABLE', ...patch }, liveAttempt(dir));
  const s = state({ lapse: 'OUTCOME' });
  const ok = storage(t); marker(ok);
  assert.equal(eligibility(s, ok, OP, HISTORY).eligible, true, 'matching marker');
  const otherHead = storage(t); marker(otherHead, { admissionHead: { ...admissionHead, position: 4 } });
  assert.deepEqual(eligibility(s, otherHead, OP, HISTORY), { eligible: false, reason: 'MARKER_MISMATCH' });
  const otherEvent = storage(t); marker(otherEvent, { admissionEventId: 'event:other' });
  assert.deepEqual(eligibility(s, otherEvent, OP, HISTORY), { eligible: false, reason: 'MARKER_MISMATCH' });
  const otherHistory = storage(t); marker(otherHistory, { historyId: H('f') });
  assert.deepEqual(eligibility(s, otherHistory, OP, HISTORY), { eligible: false, reason: 'MARKER_MISMATCH' });
  const garbage = storage(t); write(join(garbage, `${OP.slice(4)}.stopping.json`), '{"version":"x"}');
  assert.deepEqual(eligibility(s, garbage, OP, HISTORY), { eligible: false, reason: 'MARKER_INVALID' });
  // A marker beside a consumption is never packed.
  const c = storage(t), { digest } = dispatched(c);
  write(join(c, `${OP.slice(4)}.stopping.json`), '{}');
  assert.deepEqual(eligibility(state({ consumption: { digest } }), c, OP, HISTORY), { eligible: false, reason: 'MARKER_WITH_CONSUMPTION' });
});

test('a simulator FAILED outcome is final in core but not eligible; an unfinished operation is not either', (t) => {
  const dir = storage(t);
  assert.deepEqual(eligibility(state({ failed: true }), dir, OP, HISTORY), { eligible: false, reason: 'SIMULATOR_FAILED' });
  assert.deepEqual(eligibility(state(), dir, OP, HISTORY), { eligible: false, reason: 'NOT_FINAL' });
  assert.deepEqual(eligibility(state(), dir, OTHER, HISTORY), { eligible: false, reason: 'NOT_ADMITTED' });
});

test('recovery permits: a used permit as one inode under the used name packs; the two-link crash state and an unused permit do not', (t) => {
  const stem = OP.slice(4), s = state({ lapse: 'OWNER' });
  const used = storage(t); write(join(used, `${stem}.recovery-used.json`), '{}');
  assert.equal(eligibility(s, used, OP, HISTORY).eligible, true, 'used, single link');
  const crash = storage(t); write(join(crash, `${stem}.recovery-permit.json`), '{}'); linkSync(join(crash, `${stem}.recovery-permit.json`), join(crash, `${stem}.recovery-used.json`));
  assert.deepEqual(eligibility(s, crash, OP, HISTORY), { eligible: false, reason: 'PERMIT_BOTH_NAMES' }, 'linked to used, permit name not yet removed');
  const linked = storage(t); write(join(linked, `${stem}.recovery-used.json`), '{}'); linkSync(join(linked, `${stem}.recovery-used.json`), join(linked, 'elsewhere.json'));
  assert.deepEqual(eligibility(s, linked, OP, HISTORY), { eligible: false, reason: 'PERMIT_LINKED' }, 'used name with a second link');
  const unused = storage(t); write(join(unused, `${stem}.recovery-permit.json`), '{}');
  assert.deepEqual(eligibility(s, unused, OP, HISTORY), { eligible: false, reason: 'PERMIT_UNUSED' });
});
