import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { openHistoryStore } from '../../packages/core/src/store.ts';
import { openHistoryFacts } from '../../packages/core/src/adapter.ts';

const [row, fixtures] = process.argv.slice(2);
assert.ok(['M05', 'M65'].includes(row));
const cases = row === 'M05' ? ['fixture-orphan', 'fixture-packed135'] :
  ['fixture-packed135', 'fixture-gen158', 'fadapters-E5', 'fadapters-E6', 'fadapters-E8', 'fadapters-E9'];
const plain = row => JSON.parse(JSON.stringify(row));
const keys = (obj, wanted) => assert.deepEqual(Object.keys(obj).sort(), [...wanted].sort());
const coverage = { absent: 0, noTerms: 0, pending: 0, lapse: 0, consumed: 0 };
for (const name of cases) {
  const history = path.join(fixtures, name, 'case', 'history.jsonl');
  const store = openHistoryStore(history, { inspect: true, witness: false });
  const fd = fs.openSync(history, 'r');
  let facts;
  try {
    const state = store.state();
    const pin = fs.readFileSync(history + '.head');
    const bytes = fs.fstatSync(fd).size;
    const input = { history: { fd, size: bytes }, companions: { pin: { bytes: pin, label: 'pin' } }, witness: false };
    facts = openHistoryFacts(input);
    console.log(JSON.stringify({ name, identity: facts.identity(), pinSha: createHash('sha256').update(pin).digest('hex') }));
    if (row === 'M05') {
      const expected = [...state.intentAdmissions].map(([operationId, a]) => ({
        operationId, admissionPosition: a.admissionEventPosition,
        termsCommitment: state.intentDeclarations.get(operationId)?.data.termsCommitment ?? null
      })).sort((a, b) => Buffer.compare(Buffer.from(a.operationId), Buffer.from(b.operationId)));
      for (const limit of [1, 7, 4096]) {
        let after = null;
        const all = [];
        do {
          const page = facts.admittedCalls({ after, limit });
          assert.ok(page.rows.length <= limit);
          if (page.next !== null) {
            assert.equal(page.rows.length, limit);
            assert.equal(page.next, page.rows.at(-1).operationId);
            assert.ok(after === null || Buffer.compare(Buffer.from(after), Buffer.from(page.next)) < 0);
          }
          console.log(JSON.stringify({ name, limit, after, page }));
          all.push(...plain(page.rows));
          after = page.next;
        } while (after !== null);
        assert.deepEqual(all, expected);
      }
    } else {
      // Compact own-member oracle ported from m65-corpus49, with presence from the ordinary maps.
      for (const id of new Set([...state.intentDeclarations.keys(), ...state.intentAdmissions.keys(),
                ...state.intentConsumptions.keys(), ...state.admissionLapses.keys(), 'operation:absent'])) {
        const op = facts.recordReads([{ operationId: id, packedItem: null }]).rows[0].operation;
        const expected = ['intentId','historyId','head'];
        const member = (map, key) => {
          const entry = map.get(id);
          if (entry !== undefined) expected.push(key);
          assert.equal(Object.hasOwn(op, key), entry !== undefined);
          return entry;
        };
        if (member(state.intentAdmissions, 'admission')) {
          keys(op.admission, ['admissionEventId','admissionEventPosition','admissionHead','adapterIdentity']);
          keys(op.admission.adapterIdentity, ['submissionFingerprint','idempotencyKey']);
        }
        const declaration = member(state.intentDeclarations, 'declaration');
        if (declaration) {
          keys(op.declaration, ['data']);
          keys(op.declaration.data, Object.hasOwn(declaration.data, 'termsCommitment') ? ['termsCommitment'] : []);
          if (!Object.hasOwn(declaration.data, 'termsCommitment')) coverage.noTerms++;
        } else coverage.absent++;
        const consumption = member(state.intentConsumptions, 'consumption');
        if (consumption) {
          coverage.consumed++;
          keys(op.consumption, ['eventId','eventPosition','acknowledgment']);
          keys(op.consumption.acknowledgment, ['result']);
          const actual = op.consumption.acknowledgment.result, ref = consumption.acknowledgment.result;
          keys(actual, Object.hasOwn(ref, 'reportDigest') ? ['kind','reportDigest'] : ['kind']);
          assert.equal(actual.kind, ref.kind);
          if (Object.hasOwn(ref, 'reportDigest')) {
            keys(actual.reportDigest, ['algorithm','value']);
            assert.deepEqual(plain(actual.reportDigest), plain(ref.reportDigest));
          }
          assert.throws(() => keys(consumption.acknowledgment, ['result']), assert.AssertionError);
        }
        if (member(state.admissionLapses, 'lapse')) {
          coverage.lapse++;
          keys(op.lapse, ['eventId','position']);
        } else if (!consumption) coverage.pending++;
        keys(op, expected);
        console.log(JSON.stringify({ name, id, op }));
      }
    }
  } finally {
    try { facts?.close(); } finally { fs.closeSync(fd); store.close(); }
  }
}
if (row === 'M65') console.log(JSON.stringify({ coverage }));
