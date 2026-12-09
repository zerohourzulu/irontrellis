import { test } from 'node:test';
import assert from 'node:assert/strict';
import { rmSync } from 'node:fs';
import * as core from '../src/index.ts';
import * as histories from './helpers/format2-histories.mjs';
import { forkReplayStatePrivate } from '../src/state.ts';
import { withPrivateProspectiveEvent } from '../src/replay.ts';

test('forking an accepted signed history does not read or copy its history-array prefix', async t => {
  const dir=histories.tempDir();t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const {events}=await histories.richHistory(dir), result=core.replay(events);
  assert.equal(result.status,'ACCEPTED');const s=result.state;
  let reads=0;
  for (const field of ['events','eventHistoryHashes','projectionHeads']) {
    const original=s[field];
    s[field]=new Proxy(original,{get(target,p,receiver){if(typeof p==='string'&&/^\d+$/.test(p))reads++;return Reflect.get(target,p,receiver);}});
  }
  const fork=forkReplayStatePrivate(s);
  assert.equal(reads,0);
  const n=s.events.length;fork.events.push({id:'not-committed'});
  assert.equal(s.events.length,n);assert.equal(fork.events.length,n+1);
  assert.equal(fork.events[0].id,s.events[0].id);
  assert.equal(fork.head.hash,s.head.hash);
  const publicFork=core.forkReplayState(s);
  assert.deepEqual(structuredClone(publicFork.events), structuredClone([...s.events]));
});

test('private admission preflight redirects custom hooks to the original state', async t => {
  const dir=histories.tempDir();t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const {events}=await histories.richHistory(dir), at=events.findIndex(e=>e.type==='TRANSACTION_INTENT_ADMITTED');
  assert.ok(at>0);
  const prefix=core.replay(events.slice(0,at));assert.equal(prefix.status,'ACCEPTED');
  const seen=[];
  const hooks={
    validateIntentAdmissionTransition:(s,...args)=>{seen.push(s);return core.defaultReplayHooks.validateIntentAdmissionTransition(s,...args);},
    validateAdministrativeTransition:(s,...args)=>{seen.push(s);return core.defaultReplayHooks.validateAdministrativeTransition(s,...args);},
  };
  const p=withPrivateProspectiveEvent(prefix.state,events[at],hooks);
  assert.equal(p.ok,true,p.reason);assert.ok(seen.length>0);assert.ok(seen.every(s=>s===prefix.state));
});

test('public prospective states retain ordinary cloneable history arrays', async t => {
  assert.equal(core.withPrivateProspectiveEvent, undefined);
  assert.equal(core.forkReplayStatePrivate, undefined);
  const dir=histories.tempDir();t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const {events}=await histories.richHistory(dir), prefix=core.replay(events.slice(0,1));
  assert.equal(prefix.status,'ACCEPTED');
  const prospective=core.withProspectiveEvent(prefix.state,events[1]);
  assert.equal(prospective.ok,true,prospective.reason);
  assert.deepEqual(structuredClone(prospective.state.events),events.slice(0,2));
  assert.equal(prefix.state.events.length,1);
});
