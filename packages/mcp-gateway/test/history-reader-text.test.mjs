// MR-317 (Coordinator, 4 Dec 2026): an INVALID_HISTORY refusal carries Core's reader text only when the text is one of Core's
// fixed reader templates (record numbers and codes filled in). Any other text, including a crafted history's own values,
// gets the generic sentence. AT-M15 POSITION and MIGRATION (fin-g1a round 02) found the defect's identity dropped.
import "../../../scripts/test-runner-only.mjs"; import assert from 'node:assert/strict';
import {test} from 'node:test';
import {EngineError} from '../../core/src/errors.ts';
import {publicRefusalDiagnostic} from '../dist/snapshot-public-error.js';
import {completeRefusal} from '../dist/refusal-complete.js';

const GENERIC = 'The history file is damaged, out of order or fails a signature or hash check.';
const ENDING = {inspect: 'Nothing was reported.', verify: 'Nothing was verified.', snapshot: 'No snapshot was created.'};
const refuse = (message, detail) => new EngineError('INVALID_HISTORY', message, detail);

test('MR-317: a fixed reader template behind "record N: " is carried, with its position, on every command', () => {
  const message = 'record 3: record must carry exactly version, previousHash, event and recordHash';
  for (const op of ['inspect', 'verify', 'snapshot']) {
    const d = publicRefusalDiagnostic(refuse(message, {position: 3}), op);
    assert.equal(d.reason, 'INVALID_HISTORY');
    assert.equal(d.detail, 'The history file is damaged: ' + message + '. ' + ENDING[op]);
    assert.equal(d.position, 3);
  }
});

// MR-346 (M3; expectation flip): Core's rejection carries reason HISTORY_REJECTED (the closed errorReason) beside its code, which
// is its own field, rejectionCode (before, the code itself was errorReason).
test('MR-317: a migration rejection with a fixed reason keeps its text, HISTORY_REJECTED as errorReason, its code as rejectionCode and its position', () => {
  const d = publicRefusalDiagnostic(refuse('history rejected: TRANSITION_INVALID (migrated prefix incomplete)', {position: 1, reason: 'HISTORY_REJECTED', code: 'TRANSITION_INVALID'}), 'inspect');
  assert.equal(d.detail, 'The history did not pass its replay check: history rejected: TRANSITION_INVALID (migrated prefix incomplete). Nothing was reported.');
  assert.equal(d.errorReason, 'HISTORY_REJECTED');
  assert.equal(d.rejectionCode, 'TRANSITION_INVALID');
  assert.equal(d.position, 1);
});

// MR-430 L-8 (expectation flip): rejectionCode is a member of Core's closed replay codes, so the example code is a ReplayCode
// (EVENT_DATA_INVALID) where it was GRANT_DENIED, which is not one (mr430-d-rejection-code.test.mjs).
test('MR-317: a rejection whose reason is not a fixed text names only the position and the code', () => {
  const d = publicRefusalDiagnostic(refuse('history rejected at position 4: EVENT_DATA_INVALID (actor carol-payroll-7731 has no grant)', {position: 4, reason: 'HISTORY_REJECTED', code: 'EVENT_DATA_INVALID'}), 'inspect');
  assert.equal(d.detail, 'The history did not pass its replay check: history rejected at position 4: EVENT_DATA_INVALID. Nothing was reported.');
  assert.ok(!d.detail.includes('carol'), 'the event value never leaves: ' + d.detail);
  assert.equal(d.errorReason, 'HISTORY_REJECTED');
  assert.equal(d.rejectionCode, 'EVENT_DATA_INVALID');
  // A code without Core's closed reason is not shown as errorReason (MR-346 M3).
  assert.equal(publicRefusalDiagnostic(refuse('history rejected at position 4: EVENT_DATA_INVALID (x)', {position: 4, code: 'EVENT_DATA_INVALID'}), 'inspect').errorReason, undefined);
});

test('MR-317: a crafted history whose bad field value would appear in the text gets the generic sentence', () => {
  // lower-case words only: the old shape check (H2 G5) passed these; none is one of Core's templates
  for (const message of ['record 2: secret customer name', 'record 2: unparsable record: unexpected token o in json at position 9 (customer-acme)',
    'first record is unparsable: unexpected token n, "not-json" is not valid json', 'record 1: /home/alice/history.jsonl', 'record 1: C:\\cases\\h.jsonl']) {
    for (const op of ['inspect', 'verify', 'snapshot']) {
      const d = publicRefusalDiagnostic(refuse(message, {position: 2}), op);
      assert.equal(d.detail, GENERIC + ' ' + ENDING[op], message);
    }
    const c = completeRefusal(refuse(message, {position: 2}), {operation: 'inspect'});
    assert.ok(!c.detail.includes('secret') && !c.detail.includes('acme') && !c.detail.includes('alice') && !c.detail.includes('cases') && !c.detail.includes('not-json'), 'completeRefusal leaks: ' + c.detail);
  }
});

test('MR-317: the incomplete-record refusal keeps its text and its coded reason', () => {
  const d = publicRefusalDiagnostic(refuse('history file has an incomplete record', {reason: 'INCOMPLETE_RECORD'}), 'verify');
  assert.equal(d.detail, 'The history file is damaged: history file has an incomplete record. Nothing was verified.');
  assert.equal(d.errorReason, 'INCOMPLETE_RECORD');
});
