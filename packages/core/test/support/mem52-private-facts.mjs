import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {amountOf} from '../../src/canonical.ts';
import {setCapacityLimitsForTests} from '#test-seams';
import {applyEvent, withPrivateProspectiveEvent} from '../../src/replay.ts';
import {createOrdinaryReplayState, readAdmissionBudgetFacts} from '../../src/state.ts';
import {recordKey, upperRecordDelta} from '../../src/state-records.ts';
import {admittedBudgetFacts, admissionBudgetFactsKey} from '../../src/budgets.ts';
import {entityRuntime, installEntityRuntime} from '../../src/entity-runtime.ts';
import {OwnerMemoryLedger} from '../../src/owner-memory-ledger.ts';

const [file, control] = process.argv.slice(2);
const events = JSON.parse(readFileSync(file));
const create = () => createOrdinaryReplayState('irontrellis-event/2');
const ordinary = create();
const bounded = installEntityRuntime(create(), {
  memoryLedger: new OwnerMemoryLedger({stage3A:true}), entityCacheBudgetBytes:0, bodyBudgetBytes:0, eventCacheEntries:1
});
const runtime = entityRuntime(bounded);
const snapshot = s => ({keys:[...s.recordRefs.keys()], count:s.stateRecords.size, head:s.head, length:s.events.length,
  records:[...s.stateRecords].map(([key,entry]) => [key,Buffer.from(entry.leaf).toString('hex')])});
function changedRecords(s) {
  return s.lastRecordChanges.map(({kind,key}) => {
    const entry = s.stateRecords.get(recordKey(kind,key));
    assert.ok(entry);
    return {kind,key,record:entry.record,leaf:Buffer.from(entry.leaf).toString('hex')};
  });
}
const observations = [];
try {
  for (const [position,event] of events.entries()) {
    const targets = [ordinary,bounded];
    const id = event.data.intentId;
    const rawKey = admissionBudgetFactsKey(id);
    let exact, expected, changes;
    if (event.type === 'TRANSACTION_INTENT_ADMITTED') runtime.read(() => {
      const request = event.data.authorizationProof.request;
      const action = request.amount===undefined ? request : {...request,amount:amountOf(request.amount)};
      expected = [...admittedBudgetFacts(ordinary,action,event.timestamp)];
      assert.equal(expected.length,16);
      const before = targets.map(snapshot);
      assert.deepEqual(before[0],before[1]);
      const upper = targets.map(s => upperRecordDelta(s,event,position));
      assert.equal(upper[0],upper[1]);
      const trials = targets.map(s => withPrivateProspectiveEvent(s,event));
      for (const [i,trial] of trials.entries()) {
        assert.ok(trial.ok,JSON.stringify(trial.ok ? null : trial));
        assert.equal(trial.state.recordRefs.has(rawKey),i===0);
        const facts = control==='--raw-control' ? trial.state.recordRefs.get(rawKey)?.entries : readAdmissionBudgetFacts(trial.state,id);
        assert.deepEqual(facts && [...facts],expected,'private admission facts');
      }
      assert.deepEqual(trials[0].head,trials[1].head);
      changes = changedRecords(trials[0].state);
      assert.deepEqual(changedRecords(trials[1].state),changes);
      assert.equal(changes.filter(x => x.kind==='budgetUsage').length,16);
      exact = trials[0].state.stateRecords.size;
      assert.equal(trials[1].state.stateRecords.size,exact);
      assert.ok(before[0].count+upper[0]>=exact);
      for (const offset of [0,-1]) {
        setCapacityLimitsForTests({maxStateRecords:exact+offset,reservedStateRecords:0});
        try {
          for (const parent of targets) {
            const verdict = withPrivateProspectiveEvent(parent,event);
            if (offset===0) {
              assert.ok(verdict.ok,JSON.stringify(verdict.ok ? null : verdict));
              assert.equal(verdict.state.stateRecords.size,exact);
            } else {
              assert.equal(verdict.ok,false);
              assert.equal(verdict.code,'CAPACITY_EXCEEDED');
            }
          }
        } finally { setCapacityLimitsForTests(); }
      }
      assert.deepEqual(targets.map(snapshot),before);
      for (const parent of targets) {
        assert.equal(parent.recordRefs.has(rawKey),false);
        assert.equal(readAdmissionBudgetFacts(parent,id),undefined);
      }
      observations.push({position,intentId:id,before:before[0].count,exact,upperDelta:upper[0],facts:expected.length,changedRecords:changes.length});
    });
    for (const parent of targets) {
      const result = applyEvent(parent,event);
      assert.ok(result.ok,JSON.stringify(result.ok ? null : result));
    }
    if (expected) runtime.read(() => {
      assert.deepEqual(snapshot(bounded),snapshot(ordinary));
      for (const parent of targets) {
        assert.equal(parent.stateRecords.size,exact);
        assert.deepEqual(parent.recordRefs.get(rawKey)?.entries,expected);
        assert.deepEqual([...readAdmissionBudgetFacts(parent,id)],expected);
        assert.deepEqual(changedRecords(parent),changes);
      }
    });
  }
  assert.equal(observations.length,2);
  console.log(JSON.stringify({events:events.length,observations},null,2));
} finally { runtime.close(); }
