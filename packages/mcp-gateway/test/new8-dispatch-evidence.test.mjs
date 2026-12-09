import { test } from 'node:test';
import assert from 'node:assert/strict';
import { rmSync } from 'node:fs';
import { hasHistoryDispatchEvidence } from '../src/dispatch-evidence.ts';
import { replay } from '../../core/src/replay.ts';
import { stateRecordsOf } from '../../core/src/state-records.ts';
import { rebuildReplayState } from '../../core/src/state-rebuild.ts';
import * as histories from '../../core/test/helpers/format2-histories.mjs';

// The previous gateway implementation, kept only as a differential oracle.
function previous(state, intentId) {
  const admission = state.intentAdmissions.get(intentId);
  if (admission === undefined) return false;
  return state.intentConsumptions.has(intentId) || state.intentOutcomeStates.has(intentId) ||
    (state.outcomeObservations.get(intentId)?.length ?? 0) > 0 ||
    [...state.effects.values()].some(effect => effect.intentId === intentId) ||
    [...state.recordRefs.keys()].some(key => key.startsWith(`counterpartyEnvelopes\u0000${intentId}\u0000`)) ||
    [...state.reconciliationObservations.values()].some(observation => {
      const match = observation.match;
      return match?.result === 'MATCHED' && match.position === admission.admissionHead.position;
    });
}

test('indexed gateway dispatch evidence agrees with prior scan on signed replay and rebuilt prefixes', async t => {
  const dir = histories.tempDir(); t.after(() => rmSync(dir, {recursive:true,force:true}));
  const {events} = await histories.e2History(dir);
  for (let k=0; k<events.length; k++) {
    const result = replay(events.slice(0,k+1)); assert.equal(result.status,'ACCEPTED');
    const rebuilt = rebuildReplayState(stateRecordsOf(result.state).map(({kind,key,record})=>({kind,key,record})),events);
    for (const state of [result.state, rebuilt]) {
      const ids = [...state.intentAdmissions.keys(), 'intent:absent'];
      const expected = ids.map(id=>previous(state,id));
      state.effects.values = () => { throw new Error('global effect scan'); };
      state.recordRefs.keys = () => { throw new Error('global recordRefs scan'); };
      state.reconciliationObservations.values = () => { throw new Error('global observation scan'); };
      assert.deepEqual(ids.map(id=>hasHistoryDispatchEvidence(state,id)),expected, `prefix ${k}`);
    }
  }
});

test('indexed evidence preserves each gateway decision branch without global collection scans', async () => {
  // Synthetic reducer states exercise each signal independently; they are not signed histories.
  const { createReplayState, indexDispatchEffect, indexDispatchMatch, recordCounterpartyEnvelope } = await import('../../core/src/state.ts');
  for (const kind of ['none','consumption','outcome','outcome-observation','effect','envelope','matched','absent-admission']) {
    const state=createReplayState('irontrellis-event/2'), id='intent:target', pos=7;
    if(kind!=='absent-admission') state.intentAdmissions.set(id,{admissionEventPosition:pos,admissionHead:{position:pos}});
    for(let i=0;i<10000;i++) {
      state.effects.set(`other:${i}`,{intentId:`other:${i}`});
      state.recordRefs.set(`unrelated:${i}`,{});
      state.reconciliationObservations.set(`unrelated:${i}`,{match:{result:'UNMATCHED'}});
    }
    if(kind==='consumption') state.intentConsumptions.set(id,{});
    if(kind==='outcome') state.intentOutcomeStates.set(id,{});
    if(kind==='outcome-observation') state.outcomeObservations.set(id,[{}]);
    if(kind==='effect') { state.effects.set('effect:target',{intentId:id}); indexDispatchEffect(state,id); }
    if(kind==='envelope') recordCounterpartyEnvelope(state,id,'counterparty:1',`0x${'a'.repeat(64)}`,'1','event:1');
    if(kind==='matched') { state.reconciliationObservations.set('target',{match:{result:'MATCHED',position:pos}}); indexDispatchMatch(state,{result:'MATCHED',position:pos}); }
    const expected=previous(state,id);
    assert.equal(expected,!['none','absent-admission'].includes(kind),kind);
    state.effects.values=()=>{throw new Error('global effect scan');};
    state.recordRefs.keys=()=>{throw new Error('global refs scan');};
    state.reconciliationObservations.values=()=>{throw new Error('global observation scan');};
    let gets=0, has=0;
    const originalGet=state.recordRefs.get.bind(state.recordRefs), originalHas=state.recordRefs.has.bind(state.recordRefs);
    state.recordRefs.get=k=>{gets++;return originalGet(k);};
    state.recordRefs.has=k=>{has++;return originalHas(k);};
    assert.equal(hasHistoryDispatchEvidence(state,id),expected,kind);
    assert.ok(gets<=1 && has<=2,`${kind}: ${gets} gets, ${has} has`);
  }
});

test('anchored effect query matches the prior scan across signed and rebuilt prefixes', async t => {
  const { hasRecordedIntentEffect } = await import('@ramex-labs/irontrellis');
  const dir=histories.tempDir(); t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const {events}=await histories.e2History(dir);
  let withEffect=0, withoutEffect=0;
  for(let k=0;k<events.length;k++) {
    const result=replay(events.slice(0,k+1));assert.equal(result.status,'ACCEPTED');
    const rebuilt=rebuildReplayState(stateRecordsOf(result.state).map(({kind,key,record})=>({kind,key,record})),events);
    for(const state of [result.state,rebuilt]) {
      const ids=[...state.intentAdmissions.keys(),'intent:absent'];
      const expected=ids.map(id=>[...state.effects.values()].some(effect=>effect.intentId===id));
      withEffect+=expected.filter(Boolean).length;withoutEffect+=expected.filter(value=>!value).length;
      state.effects.values=()=>{throw new Error('global effects scan');};
      assert.deepEqual(ids.map(id=>hasRecordedIntentEffect(state,id)),expected,`prefix ${k}`);
    }
  }
  assert.ok(withEffect>0 && withoutEffect>0);
});

test('anchored effect query uses one indexed lookup despite unrelated effects', async () => {
  const { hasRecordedIntentEffect }=await import('@ramex-labs/irontrellis');
  const { createReplayState,indexDispatchEffect }=await import('../../core/src/state.ts');
  const state=createReplayState('irontrellis-event/2');
  for(let i=0;i<10000;i++) state.effects.set(`effect:${i}`,{intentId:`other:${i}`});
  state.effects.set('effect:target',{intentId:'intent:target'});indexDispatchEffect(state,'intent:target');
  state.effects.values=()=>{throw new Error('global effects scan');};
  let gets=0;const get=state.recordRefs.get.bind(state.recordRefs);state.recordRefs.get=key=>{gets++;return get(key);};
  assert.equal(hasRecordedIntentEffect(state,'intent:target'),true);assert.equal(gets,1);
  assert.equal(hasRecordedIntentEffect(state,'intent:missing'),false);assert.equal(gets,2);
});
