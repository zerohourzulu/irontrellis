import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createLocalDomain, createLocalOwner } from '../src/owner.ts';
import { openHistoryStore } from '../src/store.ts';
import { startFakeWitness } from './helpers/fake-witness.mjs';
import { tracked } from "./support/tmp.mjs";

test('existing store observes newly signed witness requirement before the next read', {timeout:120000},async t=>{
  const root=tracked(mkdtempSync(join(tmpdir(),'witness-live-store-')));
  const witness=await startFakeWitness({name:'witness-live-store'});let store;
  t.after(async()=>{if(store)store.close();await witness.close();rmSync(root,{recursive:true,force:true,maxRetries:10});});
  const historyFile=join(root,'history.jsonl');
  const owner=await createLocalOwner({historyFile,domain:createLocalDomain(),owner:'operator',controller:'host',now:Date.now});
  store=openHistoryStore(historyFile);
  assert.ok(store.state());
  await owner.addWitness({url:witness.url,verifierKey:witness.verifierKey},{mode:'sync',requireOnOpen:true,cacheMs:0});
  witness.down=true;
  const status=store.witnessStatus();assert.equal(status.policy.requireOnOpen,true);
  await assert.rejects(store.checkWitnesses(),e=>e.code==='WITNESS_UNAVAILABLE');
  assert.throws(()=>store.state(),e=>e.code==='WITNESS_UNAVAILABLE');
  witness.down=false;await store.checkWitnesses();assert.ok(store.state());
});

test('offline binding never exempts its owner handle from the new signed requirement', {timeout:120000},async t=>{
  const root=tracked(mkdtempSync(join(tmpdir(),'witness-live-offline-')));
  const witness=await startFakeWitness({name:'witness-live-offline'});
  t.after(async()=>{await witness.close();rmSync(root,{recursive:true,force:true,maxRetries:10});});
  const historyFile=join(root,'history.jsonl');
  const owner=await createLocalOwner({historyFile,domain:createLocalDomain(),owner:'operator',controller:'host',now:Date.now});
  witness.down=true;
  const binding=await owner.addWitness({url:witness.url,verifierKey:witness.verifierKey},{mode:'sync',requireOnOpen:true,cacheMs:0},{allowOffline:true});
  assert.ok(binding.eventId,'the offline signed binding was recorded');assert.equal(binding.registered,false);
  assert.equal(binding.checkpoint?.code,'CHECKPOINT_SUPPRESSED');assert.equal(binding.checkpoint?.reason,'WITNESS_CHECK_PENDING');assert.match(binding.checkpoint?.message,/checkWitnesses/);
  await assert.rejects(owner.createAgent({id:'offline-agent'}),e=>e.code==='WITNESS_UNAVAILABLE');
  witness.down=false;
  await owner.checkWitnesses({force:true});
  await owner.createAgent({id:'recovered-agent'});
});

test('a handle that misses two bindings enforces the latest full signed witness set', {timeout:120000},async t=>{
  const root=tracked(mkdtempSync(join(tmpdir(),'witness-live-two-')));
  const one=await startFakeWitness({name:'witness-live-one',seed:41});
  const two=await startFakeWitness({name:'witness-live-two',seed:42});let store;
  t.after(async()=>{if(store)store.close();await one.close();await two.close();rmSync(root,{recursive:true,force:true,maxRetries:10});});
  const historyFile=join(root,'history.jsonl');
  const owner=await createLocalOwner({historyFile,domain:createLocalDomain(),owner:'operator',controller:'host',now:Date.now});
  store=openHistoryStore(historyFile);assert.ok(store.state());
  await owner.addWitness({url:one.url,verifierKey:one.verifierKey},{mode:'sync',requireOnOpen:true,cacheMs:0});
  await owner.addWitness({url:two.url,verifierKey:two.verifierKey},{mode:'sync',requireOnOpen:true,cacheMs:0});
  two.down=true;
  const status=store.witnessStatus();assert.equal(status.policy.witnesses.length,2);
  await assert.rejects(store.checkWitnesses({force:true}),e=>e.code==='WITNESS_UNAVAILABLE');
  assert.throws(()=>store.state(),e=>e.code==='WITNESS_UNAVAILABLE');
  two.down=false;await store.checkWitnesses({force:true});assert.equal(store.witnessStatus().policy.witnesses.length,2);
});

test('a live handle observes a later signed unbinding without retaining the old gate', {timeout:120000},async t=>{
  const root=tracked(mkdtempSync(join(tmpdir(),'witness-live-unbind-')));
  const witness=await startFakeWitness({name:'witness-live-unbind',seed:43});let store;
  t.after(async()=>{if(store)store.close();await witness.close();rmSync(root,{recursive:true,force:true,maxRetries:10});});
  const historyFile=join(root,'history.jsonl');
  const owner=await createLocalOwner({historyFile,domain:createLocalDomain(),owner:'operator',controller:'host',now:Date.now});
  await owner.addWitness({url:witness.url,verifierKey:witness.verifierKey},{mode:'sync',requireOnOpen:true,cacheMs:0});
  store=openHistoryStore(historyFile);await store.checkWitnesses({force:true});assert.ok(store.state());
  await owner.removeWitness(witness.verifierKey);witness.down=true;
  assert.equal(store.witnessStatus(),undefined);
  assert.ok(store.state());
});

test('a binding changed during a network check stays gated until a new answer', {timeout:120000},async t=>{
  const root=tracked(mkdtempSync(join(tmpdir(),'witness-rebind-during-check-')));const witness=await startFakeWitness({name:'witness-rebind-during-check',seed:53});let store,release,entered,hold=false;
  const reached=new Promise(resolve=>{entered=resolve;});const gate=new Promise(resolve=>{release=resolve;});
  t.after(async()=>{release();if(store)store.close();await witness.close();rmSync(root,{recursive:true,force:true,maxRetries:10});});
  const historyFile=join(root,'history.jsonl');const owner=await createLocalOwner({historyFile,domain:createLocalDomain(),owner:'operator',controller:'host',now:Date.now});
  await owner.addWitness({url:witness.url,verifierKey:witness.verifierKey},{mode:'sync',requireOnOpen:false});
  const fetch=async(url,init)=>{if(hold&&url.includes('/v1/histories/')){hold=false;entered();await gate;}return globalThis.fetch(url,init);};
  store=openHistoryStore(historyFile,{witness:{witnesses:[{url:witness.url,verifierKey:witness.verifierKey}],fetch}});await store.checkWitnesses({force:true});
  const one=await owner.addWitness({url:witness.url,verifierKey:witness.verifierKey},{mode:'sync',maxUnwitnessedEvents:200});assert.ok(one.eventId);
  hold=true;const pending=store.checkWitnesses();await reached;
  const two=await owner.addWitness({url:witness.url,verifierKey:witness.verifierKey},{mode:'sync',maxUnwitnessedEvents:201});assert.ok(two.eventId);
  witness.down=true;release();await assert.rejects(pending,e=>e.code==='WITNESS_UNAVAILABLE');
  assert.equal(store.witnessStatus().checkRequired,true);assert.throws(()=>store.state(),e=>e.code==='WITNESS_UNAVAILABLE');
  witness.down=false;await store.checkWitnesses();assert.ok(store.state());
});
