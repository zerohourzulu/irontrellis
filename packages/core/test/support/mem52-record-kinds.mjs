// Run from the repository root with the kind inventory and frozen relay history.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {basename} from 'node:path';
import {createOrdinaryReplayState} from '../../src/state.ts';
import {installEntityRuntime, entityRuntime} from '../../src/entity-runtime.ts';
import {applyEvent} from '../../src/replay.ts';
import {STATE_RECORD_KINDS, canonicalRecordText, recordKey, stateRecordsOf} from '../../src/state-records.ts';

const [inventoryPath, relayPath, ...files] = process.argv.slice(2);
assert(inventoryPath && relayPath && files.length, 'provide inventory, relay events and fixture paths');
const inventory = JSON.parse(readFileSync(inventoryPath));
assert.deepEqual(inventory.rows.map(row => row.kind), [...STATE_RECORD_KINDS]);
const population = new Set(inventory.rows.filter(row => row.residentPopulation).map(row => row.kind));
const keyOf = entry => recordKey(entry.kind, entry.key);
const byteOrder = (a,b) => Buffer.compare(Buffer.from(a),Buffer.from(b));
const seen = new Set();
const cases = [];
for (const file of [...files, relayPath]) {
  const bytes = readFileSync(file);
  const events = file.endsWith('.jsonl') ? bytes.toString().trimEnd().split('\n').map(line => JSON.parse(line).event) : JSON.parse(bytes);
  const ordinary = createOrdinaryReplayState('irontrellis-event/2');
  const bounded = installEntityRuntime(createOrdinaryReplayState('irontrellis-event/2'), {bodyBudgetBytes:0,entityCacheBudgetBytes:0,eventCacheEntries:1});
  const runtime = entityRuntime(bounded);
  const counts = {};
  const checkpoints = [];
  try {
    for (const [position,event] of events.entries()) {
      for (const state of [ordinary,bounded]) {
        const verdict = applyEvent(state,event);
        assert(verdict.ok, JSON.stringify({fixture:basename(file),position,verdict}));
      }
      assert.deepEqual(bounded.head,ordinary.head);
      if (position !== events.length-1 && event.type !== 'STATE_CHECKPOINT' && event.type !== 'WITNESSES_BOUND') continue;
      runtime.read(() => {
        const keys = [...ordinary.stateRecords.keys()];
        assert.deepEqual([...bounded.stateRecords.keys()],keys);
        const sorted = keys.toSorted(byteOrder);
        const actual = stateRecordsOf(bounded);
        assert.deepEqual(actual.map(keyOf),sorted);
        assert.equal(bounded.stateRecords.size,keys.length);
        let populationBytes = 0;
        for (const entry of actual) {
          const key = keyOf(entry);
          const expected = ordinary.stateRecords.get(key);
          assert.deepEqual(entry,expected);
          counts[entry.kind] = (counts[entry.kind] ?? 0) + 1;
          seen.add(entry.kind);
          if (population.has(entry.kind)) populationBytes += Buffer.byteLength(canonicalRecordText(expected.record));
        }
        assert.equal(runtime.ledger.residentPopulationBodyBytes(),populationBytes);
        checkpoints.push({position, records:keys.length, populationBytes});
      });
    }
  } finally { runtime.close(); }
  cases.push({fixture:file === relayPath ? basename(file) : file, sha256:createHash('sha256').update(bytes).digest('hex'), events:events.length, comparisonsByKind:counts, checkpoints});
}
const missing = STATE_RECORD_KINDS.filter(kind=>!seen.has(kind));
console.log(JSON.stringify({cases,missing},null,2));
assert.deepEqual(missing,[], 'record kinds missing from retained comparisons');
