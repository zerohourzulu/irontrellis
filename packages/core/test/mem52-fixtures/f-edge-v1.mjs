// node scripts/with-test-seams.mjs packages/core/test/mem52-fixtures/f-edge-v1.mjs OUT [admissionOrdinal 1..4] [reserveRecords] [reserveBytes]
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { setCapacityLimitsForTests } from '#test-seams';
import { upperRecordDelta } from '../../src/state-records.ts';
import { root, directory, digest, integer, ordinary, bounded, summary, manifest } from './common.mjs';

const [output, n = '1', r = '8', b = '4096'] = process.argv.slice(2);
const ordinal = integer(n, 'admission ordinal', 1, 4);
const reserveRecords = integer(r, 'reserve records', 1, 100000);
const reserveBytes = integer(b, 'reserve bytes', 1, 10000000);
const input = 'conformance/v2-g3/histories/budget-v2.jsonl';
const file = path.join(root, input);
const lines = fs.readFileSync(file, 'utf8').trimEnd().split('\n');
const events = lines.map(line => JSON.parse(line).event);
const pos = events.map((e, i) => e.type === 'TRANSACTION_INTENT_ADMITTED' ? i : -1).filter(i => i >= 0)[ordinal - 1];
const control = events.findIndex((e, i) => i > pos && ['BUDGET_DECLARED','BUDGET_CLOSED','STATE_CHECKPOINT'].includes(e.type));
assert.ok(control > pos);
const dir = directory(output);
const files = [], cases = [];
for (const [kind, position] of [['session', pos], ['control', control]]) {
  const name = kind + '.jsonl';
  const bytes = Buffer.from(lines.slice(0, position + 1).join('\n') + '\n');
  const target = path.join(dir, name);
  fs.writeFileSync(target, bytes);
  files.push(name);
  const before = ordinary(Buffer.from(lines.slice(0, position).join('\n') + '\n'));
  const after = summary(ordinary(bytes));
  const upper = before.stateRecords.size + upperRecordDelta(before, events[position], position);
  assert.ok(upper > after.records, 'accepted exact-limit trial must need an exact record count');
  function check(label, limits, code) {
    setCapacityLimitsForTests(limits);
    try {
      if (code) {
        let failure;
        for (const read of [() => ordinary(bytes), () => bounded(target)]) {
          assert.throws(read, e => {
            assert.equal(e.code, 'INVALID_HISTORY');
            assert.deepEqual(e.detail, { position, reason: 'HISTORY_REJECTED', code }); // MR-346
            if (failure) assert.equal(e.message, failure);
            failure = e.message;
            return true;
          });
        }
        cases.push({ label, file: name, position, limits, expected: { code, position, message: failure } });
      } else {
        assert.deepEqual(summary(ordinary(bytes)), after);
        assert.deepEqual(bounded(target), after);
        cases.push({ label, file: name, position, limits, expected: after, upperRecordBound: upper });
      }
    } finally { setCapacityLimitsForTests(); }
  }
  if (kind === 'session') {
    check('at record reserve', {maxStateRecords: after.records + reserveRecords, reservedStateRecords: reserveRecords});
    check('one record inside reserve', {maxStateRecords: after.records + reserveRecords - 1, reservedStateRecords: reserveRecords}, 'CAPACITY_RESERVED');
    check('at byte reserve', {maxFileBytes: bytes.length + reserveBytes, reservedFileBytes: reserveBytes});
    check('one byte inside reserve', {maxFileBytes: bytes.length + reserveBytes - 1, reservedFileBytes: reserveBytes}, 'CAPACITY_RESERVED');
  } else {
    // The preceding non-control prefix fits outside the reserve, the final control fits exactly at HARD.
    const growth = after.records - before.stateRecords.size;
    check('control inside reserve at hard record cap', {maxStateRecords: after.records, reservedStateRecords: growth});
    check('one record past hard cap', {maxStateRecords: after.records - 1, reservedStateRecords: 0}, 'CAPACITY_EXCEEDED');
    check('control inside reserve at hard byte cap', {maxFileBytes: bytes.length, reservedFileBytes: bytes.length - before.canonicalBytes});
    check('one byte past hard cap', {maxFileBytes: bytes.length - 1, reservedFileBytes: 0}, 'CAPACITY_EXCEEDED');
  }
}
manifest(dir, 'F-edge', import.meta.filename, {ordinal, reserveRecords, reserveBytes}, {[input]: digest(file)}, {cases}, files);
