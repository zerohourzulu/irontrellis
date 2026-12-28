// MR-317/318 (Coordinator, 4 Dec 2026): the one allow-list of Core's fixed INVALID_HISTORY reader texts that may leave a
// refusal (the gateway's three forms and the CLI's upgrade refusal import it). Anything else, including identifiers a history
// supplies, is not printed.
import "../../../scripts/test-runner-only.mjs"; import assert from 'node:assert/strict';
import {test} from 'node:test';
import {historyReaderText} from '../src/internal-memory-gateway.ts';

test('MR-318: fixed templates pass, with their record number', () => {
  for (const m of ['history file has an incomplete record', 'record 3: record must carry exactly version, previousHash, event and recordHash',
    'record 1643: record integrity check failed', 'record 7: not valid UTF-8', 'history rejected: TRANSITION_INVALID (migrated prefix incomplete)'])
    assert.equal(historyReaderText(m), m);
  assert.equal(historyReaderText('history rejected at position 4: GRANT_DENIED (actor carol has no grant)'), 'history rejected at position 4: GRANT_DENIED');
});

test('MR-318: Core\'s strict parser messages (fixed phrases, an offset) pass behind its three wrappers; a quoted key does not', () => {
  for (const m of ['record 3: unparsable record: unexpected token at offset 460', 'first record is unparsable: unexpected token at offset 0',
    "record 2: record is not canonical: a number outside ±(2^53−1) at offset 12", 'record 4: unparsable record: a lone surrogate in a string at offset 7',
    "record 5: unparsable record: expected ',' or '}' at offset 31", 'first record is unparsable: a byte order mark is not allowed',
    'record 6: unparsable record: nesting deeper than 64', 'record 7: unparsable record: invalid \\u escape at offset 9'])
    assert.equal(historyReaderText(m), m, m);
  for (const m of ['record 3: unparsable record: duplicate key "customer-secret"', 'record 3: unparsable record: unexpected token at offset 460 secret',
    'record 3: unparsable record: something else at offset 4', 'record 3: unparsable record: Unexpected token o in JSON at position 9'])
    assert.equal(historyReaderText(m), undefined, m);
});

test('MR-318: text a history supplies never passes, even lower-case words the old shape check (H2 G5) let through', () => {
  for (const m of ['tenure alice-payroll names an unknown role', 'an observation without its reconciliation-cursor carol-account',
    'record 2: secret customer name', 'record 2: unparsable record: Unexpected token o in JSON at position 9',
    'first record is unparsable: Unexpected token n, "not-json" is not valid JSON', 'record 1: /home/alice/h.jsonl', '', 'x'.repeat(300)])
    assert.equal(historyReaderText(m), undefined, m);
  for (const v of [undefined, null, 7, {}, ['history file has an incomplete record']]) assert.equal(historyReaderText(v), undefined);
});
