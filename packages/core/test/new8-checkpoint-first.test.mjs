import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createLocalOwner, openLocalOwner, createLocalDomain, replay } from '../src/index.ts';
import { keyPairFromPrivateKey } from '../src/crypto/suites.ts';
import { signerFromKeyPair } from '../src/signer.ts';
import { tracked } from "./support/tmp.mjs";

test('automatic checkpoint waits until the first interval is reached and resumes counting after it', async t => {
  const dir=tracked(mkdtempSync(join(tmpdir(),'it-first-checkpoint-')));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const key=keyPairFromPrivateKey('ed25519','owner:1',`0x${'1'.padStart(64,'0')}`);
  const owner=await createLocalOwner({historyFile:join(dir,'history.jsonl'),domain:createLocalDomain(),owner:'owner',controller:'operator',now:()=>Date.now(),signer:signerFromKeyPair(key),witness:false,nextKey:false,checkpointPolicy:{everyEvents:4}});
  t.after(()=>owner.close());
  assert.equal(owner.exportHistory().length,2);
  await owner.createAgent({id:'a'});
  assert.equal(owner.exportHistory().some(e=>e.type==='STATE_CHECKPOINT'),false);
  await owner.createAgent({id:'b'});
  let history=owner.exportHistory();
  assert.deepEqual(history.map(e=>e.type),['DEPLOYMENT_INITIALIZED','PRINCIPAL_CREATED','AGENT_CREATED','AGENT_CREATED','STATE_CHECKPOINT']);
  assert.equal(replay(history).status,'ACCEPTED');
  await owner.createAgent({id:'c'});
  history=owner.exportHistory();
  assert.equal(history.at(-1).type,'AGENT_CREATED');
  assert.equal(history.filter(e=>e.type==='STATE_CHECKPOINT').length,1);
});

test('checkpoint interval survives reopening both before and after the first checkpoint', async t => {
  const dir=tracked(mkdtempSync(join(tmpdir(),'it-checkpoint-reopen-')));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const key=keyPairFromPrivateKey('ed25519','owner:1',`0x${'2'.padStart(64,'0')}`);
  const common={historyFile:join(dir,'history.jsonl'),domain:createLocalDomain(),owner:'owner',controller:'operator',now:()=>Date.now(),signer:signerFromKeyPair(key),witness:false};
  let owner=await createLocalOwner({...common,nextKey:false,checkpointPolicy:{everyEvents:4}});
  t.after(()=>owner.close());
  await owner.createAgent({id:'a'});
  owner.close(); owner=openLocalOwner(common);
  assert.equal(owner.exportHistory().filter(e=>e.type==='STATE_CHECKPOINT').length,0);
  await owner.createAgent({id:'b'});
  assert.equal(owner.exportHistory().filter(e=>e.type==='STATE_CHECKPOINT').length,1);
  owner.close(); owner=openLocalOwner(common);
  for (const id of ['c','d','e']) await owner.createAgent({id});
  assert.equal(owner.exportHistory().filter(e=>e.type==='STATE_CHECKPOINT').length,1);
  await owner.createAgent({id:'f'});
  const events=owner.exportHistory();
  assert.equal(events.filter(e=>e.type==='STATE_CHECKPOINT').length,2);
  assert.equal(events.at(-1).type,'STATE_CHECKPOINT');
  assert.equal(replay(events).status,'ACCEPTED');
});

// B6 item 6 (B6-CONFIRM-01 item 6; RULING-EVERYEVENTS-02, 9 Nov 2026: "The creation batch is not interrupted by an automatic
// checkpoint; a checkpoint due at its end is emitted with the next write"). As the code applies it: createLocalOwner writes
// [DEPLOYMENT_INITIALIZED, PRINCIPAL_CREATED] in one append (owner.ts createWithSigner: createHistoryStore(initial), then
// attach), and no automatic checkpoint is attempted on that path (autoCheckpoint runs only through checkpointAfterCommitted,
// after a write of the handle). With everyEvents 1 or 2 the count, from the genesis, is due when the batch ends: checkpointDue
// reports it, also after a reopen (opening never appends). The next write emits it at position 3, then the interval's cadence
// goes on (autoCheckpoint: no STATE_CHECKPOINT among the last everyEvents events).
for (const every of [1,2]) test(`B6 item 6, creation batch at everyEvents ${every}: no automatic checkpoint inside or right after the creation; due at its end (checkpointDue, also after a reopen, which appends nothing); the next write emits it at position 3; then one after every ${every===1?'':'2 '}non-checkpoint event${every===1?'':'s'}`, async t => {
  const { checkpointDue } = await import('../src/index.ts');
  const dir=tracked(mkdtempSync(join(tmpdir(),'it-creation-batch-')));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const key=keyPairFromPrivateKey('ed25519','owner:1',`0x${(0x60+every).toString(16).padStart(64,'0')}`);
  const common={historyFile:join(dir,'history.jsonl'),domain:createLocalDomain(),owner:'owner',controller:'operator',now:()=>Date.now(),signer:signerFromKeyPair(key),witness:false};
  let owner=await createLocalOwner({...common,nextKey:false,checkpointPolicy:{everyEvents:every}});
  t.after(()=>owner.close());
  const types=()=>owner.exportHistory().map(e=>e.type);
  const due=()=>{ const d=checkpointDue(replay(owner.exportHistory()).state); return d===undefined?undefined:{...d}; };
  assert.deepEqual(types(),['DEPLOYMENT_INITIALIZED','PRINCIPAL_CREATED'],'the creation batch, and no checkpoint in or after it');
  assert.deepEqual(due(),{everyEvents:every,eventsSinceCheckpoint:2,requiredSignatures:1},'due when the batch ends (the count includes the genesis)');
  owner.close(); owner=openLocalOwner(common);
  assert.deepEqual(types(),['DEPLOYMENT_INITIALIZED','PRINCIPAL_CREATED'],'opening appends nothing');
  assert.deepEqual(due(),{everyEvents:every,eventsSinceCheckpoint:2,requiredSignatures:1},'still due after the reopen');
  await owner.createAgent({id:'a'});
  let history=owner.exportHistory();
  assert.deepEqual(history.map(e=>e.type),['DEPLOYMENT_INITIALIZED','PRINCIPAL_CREATED','AGENT_CREATED','STATE_CHECKPOINT'],'the next write emits it');
  assert.deepEqual([history[3].data.checkpointId,history[3].data.head.position],['checkpoint:3',2],'the automatic checkpoint at position 3, over the state at the write');
  assert.equal(due(),undefined);
  for (const id of ['b','c']) await owner.createAgent({id});
  history=owner.exportHistory();
  assert.deepEqual(history.flatMap((e,p)=>e.type==='STATE_CHECKPOINT'?[p]:[]),every===1?[3,5,7]:[3,6],'the cadence after it');
  assert.equal(replay(history).status,'ACCEPTED');
});
