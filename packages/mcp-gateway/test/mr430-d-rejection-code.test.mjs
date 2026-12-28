// MR-430 L-8 (second Fable review of 1183d385): a HISTORY_REJECTED refusal's detail.code leaves as rejectionCode only when it
// is one of Core's closed replay rejection codes (ReplayCode, core/src/types.ts), by membership, as errorReason is (MR-428).
// Before, a shape test (upper-case letters and underscores) let any such token through, and would have dropped a closed code
// of another shape. Red at e26674cd: a shaped value outside the set (GRANT_DENIED, NOT_A_REPLAY_CODE) left as rejectionCode.
// Core's codes today: 27, none with a digit or any character outside [A-Z_], none longer than 40 characters, so the old shape
// test dropped none of them; its fault was the values it let through.
import "../../../scripts/test-runner-only.mjs"; import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import {EngineError} from '../../core/src/errors.ts';
import {publicRefusalDiagnostic} from '../dist/snapshot-public-error.js';

/** Core's closed set, read from the ReplayCode union in types.ts (independent of the gateway's own list). */
const TYPES = readFileSync(new URL('../../core/src/types.ts', import.meta.url), 'utf8');
const REPLAY_CODES = /export type ReplayCode =([\s\S]*?);/.exec(TYPES)[1].match(/"([^"]+)"/g).map((s) => s.slice(1, -1));
const rejected = (code) => new EngineError('INVALID_HISTORY', `history rejected at position 4: ${code} (x)`, {position: 4, reason: 'HISTORY_REJECTED', code});

test('MR-430 L-8: every code of Core\'s ReplayCode union leaves as rejectionCode, on every command', () => {
  assert.equal(REPLAY_CODES.length, 27, 'the union as read at e26674cd (a changed count means the set changed: re-read this test)');
  for (const code of REPLAY_CODES) {
    for (const op of ['inspect', 'verify', 'snapshot']) {
      const d = publicRefusalDiagnostic(rejected(code), op);
      assert.equal(d.errorReason, 'HISTORY_REJECTED', op + ' ' + code);
      assert.equal(d.rejectionCode, code, op + ' ' + code);
    }
  }
});

test('MR-430 L-8: a value outside Core\'s closed set never leaves as rejectionCode, whatever its shape', () => {
  for (const code of ['GRANT_DENIED', 'NOT_A_REPLAY_CODE', 'INVALID_HISTORY', 'HISTORY_REJECTED', 'EVENT_DATA_INVALID_', 'CODE_2', 'event_data_invalid', 'EVENT DATA', '']) {
    assert.equal(REPLAY_CODES.includes(code), false, code + ' is not a ReplayCode');
    for (const op of ['inspect', 'verify', 'snapshot']) {
      const d = publicRefusalDiagnostic(rejected(code), op);
      assert.equal(d.errorReason, 'HISTORY_REJECTED', op + ' ' + code + ': the closed reason still leaves');
      assert.equal(Object.hasOwn(d, 'rejectionCode'), false, op + ' ' + JSON.stringify(code) + ': not a member of Core\'s replay codes, so not shown as rejectionCode');
    }
  }
  for (const code of [undefined, 7, null, {}]) assert.equal(Object.hasOwn(publicRefusalDiagnostic(rejected(code), 'inspect'), 'rejectionCode'), false, String(code) + ': not a string code');
});

test('MR-430 L-8: a closed replay code beside a reason other than HISTORY_REJECTED is not shown as rejectionCode', () => {
  const d = publicRefusalDiagnostic(new EngineError('INVALID_HISTORY', 'record 3: record hash chain mismatch', {position: 3, reason: 'HASH_CHAIN', code: 'EVENT_DATA_INVALID'}), 'inspect');
  assert.equal(d.errorReason, 'HASH_CHAIN');
  assert.equal(Object.hasOwn(d, 'rejectionCode'), false, 'rejectionCode belongs to HISTORY_REJECTED only');
});
