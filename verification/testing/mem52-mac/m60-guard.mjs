// m60-boundaries01 and m60-row-guard01. Inject extracted candidates at the
// projector call site in memory. Keep capture and refusal translation intact.
import fs from 'node:fs';
import assert from 'node:assert/strict';
import {registerHooks} from 'node:module';
import {createHash} from 'node:crypto';
const target = new URL('../../../packages/core/src/record-read-facts.ts', import.meta.url);
const needle = 'captureData(compact(state, family, selector), 65_536, 4096, 16)';
let hits = 0;
const seam = registerHooks({load(url, context, next) {
  const result = next(url, context);
  if (url !== target.href) return result;
  const raw = fs.readFileSync(target, 'utf8');
  assert.equal(raw.split(needle).length, 2);
  hits++;
  return {...result, source: raw.replace(needle, 'captureData(globalThis.mem52Row, 65_536, 4096, 16)')};
}});
const {projectRecordReadFacts} = await import(target);
seam.deregister();
assert.equal(hits, 1);
const hash = '0x' + '1'.repeat(64), state = {eventHistoryHashes:[hash],
  head:{hash,position:1,canonicalTime:1}, intentAdmissions:new Map(), intentDeclarations:new Map(),
  intentConsumptions:new Map(), admissionLapses:new Map()};
const capture = row => {
  globalThis.mem52Row = row;
  try { return projectRecordReadFacts(state, undefined, undefined, {operationId:'operation:test', packedItem:null}); }
  finally { delete globalThis.mem52Row; }
};
const bytes = size => {
  const row = {chunks:Array(63).fill('x'.repeat(1024)), tail:''};
  row.tail = 'x'.repeat(size - Buffer.byteLength(JSON.stringify(row)));
  assert.equal(Buffer.byteLength(JSON.stringify(row)), size);
  return row;
};
const depth = n => { let row = null; while (n--) row = {v:row}; return row; };
for (const [name, bound, make] of [['bytes',65536,bytes],['nodes',4096,n => Array(n-1).fill(null)],['depth',16,depth]]) {
  for (const n of [bound-1, bound]) {
    const row = make(n);
    assert.deepEqual(capture(row), row);
    console.log('captured intact', name, n, createHash('sha256').update(JSON.stringify(row)).digest('hex'));
  }
  const large = make(bound+1);
  assert.throws(() => capture(large), error => {
    assert.equal(error.code, 'READ_UNAVAILABLE');
    assert.deepEqual(error.detail, {reason:'FACTS_UNAVAILABLE'});
    console.log('refused', name, bound+1, error.code, error.detail, error.message);
    return true;
  });
}

// An unmodified source import independently exercises the actual projector's string bound.
const actual = await import(new URL(target.href + '?unmodified'));
for (const n of [4095,4096,4097]) {
  const value = 'x'.repeat(n);
  state.intentConsumptions.set('operation:test',{intentId:'operation:test',eventId:'event:test',eventPosition:1,
    acknowledgment:{result:{kind:'SIMULATED_SUBMISSION',reportDigest:{algorithm:'test',value}}}});
  const project = () => actual.projectRecordReadFacts(state,undefined,undefined,{operationId:'operation:test',packedItem:null});
  if (n <= 4096) assert.equal(project().consumption.acknowledgment.result.reportDigest.value,value);
  else assert.throws(project, e => e.code === 'READ_UNAVAILABLE' && e.detail.reason === 'FACTS_UNAVAILABLE');
  console.log('real projector string boundary',n);
}
