import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import * as core from '../src/index.ts';
import { admittedBudgetFacts } from '../src/budgets.ts';
import { readAdmissionBudgetFacts, forkReplayStatePrivate } from '../src/state.ts';
import { rebuildReplayState, rebuildReplayStateForExport } from '../src/state-rebuild.ts';
import * as histories from './helpers/format2-histories.mjs';

const accepted = events => { const r = core.replay(events); assert.equal(r.status, 'ACCEPTED', `${r.code} ${r.reason}`); return r.state; };
function check(events) {
  const live = accepted(events);
  const records = core.stateRecordsOf(live).map(({kind,key,record}) => ({kind,key,record}));
  const rebuilt = rebuildReplayState(records, events);
  for (const [id, admission] of live.intentAdmissions) {
    const event = events[admission.admissionEventPosition];
    const original = accepted(events.slice(0, admission.admissionEventPosition));
    const request = event.data.authorizationProof.request;
    const oldFacts = admittedBudgetFacts(original, request, event.timestamp);
    assert.deepEqual(readAdmissionBudgetFacts(live, id), oldFacts, `live facts ${id}`);
    assert.deepEqual(readAdmissionBudgetFacts(rebuilt, id), oldFacts, `rebuilt facts ${id}`);
  }
  return live.intentAdmissions.size;
}
test('admission budget facts match replayed historical prefixes after rebuild', async () => {
  const dir = histories.tempDir();
  try {
    const architect = JSON.parse(readFileSync(join(import.meta.dirname, '..', '..', '..', 'conformance', 'v2-g3', 'histories', 'budget-v2.json'), 'utf8'));
    const count = check(architect) + check((await histories.e2History(dir)).events) + check((await histories.richHistory(dir)).events);
    assert.ok(count > 0, 'fixtures must exercise admissions');
  } finally { rmSync(dir, {recursive:true, force:true}); }
});

test('lazy reconstructed admission facts do not modify the base record map through a fork', () => {
  const events = JSON.parse(readFileSync(join(import.meta.dirname, '..', '..', '..', 'conformance', 'v2-g3', 'histories', 'budget-v2.json'), 'utf8'));
  const live = accepted(events);
  const records = core.stateRecordsOf(live).map(({kind,key,record}) => ({kind,key,record}));
  const rebuilt = rebuildReplayStateForExport(records, events);
  const keysBefore = [...rebuilt.recordRefs.keys()];
  const fork = forkReplayStatePrivate(rebuilt);
  assert.ok(fork);
  for (const [id] of live.intentAdmissions) assert.deepEqual(readAdmissionBudgetFacts(fork,id),readAdmissionBudgetFacts(live,id));
  assert.deepEqual([...rebuilt.recordRefs.keys()],keysBefore);
  assert.equal(core.stateRootOf(rebuilt).root,core.stateRootOf(live).root);
});

test('incremental admission facts handle reverse queries and retry after a historical read fails', () => {
  const raw=JSON.parse(readFileSync(join(import.meta.dirname,'..','..','..','conformance','v2-g3','histories','budget-v2.json'),'utf8'));
  const live=accepted(raw);
  const records=core.stateRecordsOf(live).map(({kind,key,record})=>({kind,key,record}));
  let armed=false;
  const events=raw.map((event,position)=>position===9 ? new Proxy(event,{get(target,key,receiver){
    if(armed && key==='data'){armed=false;throw new Error('simulated historical body read failure');}
    return Reflect.get(target,key,receiver);
  }}):event);
  const rebuilt=rebuildReplayStateForExport(records,events,{canonicalBytes:0,projectionHead:live.projectionHeads[live.head.position]});
  const ids=[...live.intentAdmissions.keys()].reverse();
  assert.ok(ids.length>1);
  armed=true;
  assert.throws(()=>readAdmissionBudgetFacts(rebuilt,ids[0]),/event 9 is not canonical/);
  for(const id of ids) assert.deepEqual(readAdmissionBudgetFacts(rebuilt,id),readAdmissionBudgetFacts(live,id),id);
  assert.equal(core.stateRootOf(rebuilt).root,core.stateRootOf(live).root);
});
