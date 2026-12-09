// MEM-01 Stage 3A, commit "origin registry and check" (Builder's coding agent, 18 Nov 2026). 3A note 01 R05 part 2;
// DESIGN-06 3A para 1; PSEUDOCODE-06 A1 (allocate, acquireWhole, validate); RULINGS-06 S3-03; TESTS-06 A1 (core rows).
// On a stage-3A ledger in the test build, every view shown to the ledger (a provider's enumeration, a scratch scope) must
// be a whole dedicated store whose origin the staging-buffer helpers recorded, a bare record of one, or a subview of a
// store whose whole owner is live now (granted by the last enumeration of a registered provider, or shown whole by an
// active scratch scope). Anything else is OWNER_LEDGER_SHARED_BACKING, raised inside the sample, before any value of it
// is observed. Grants are live and scoped: no historical weak set. Other ledgers (option off) keep today's behavior.
// Contrasts (run in copies): a size-only check accepts the forged full-span view; a historical weak set accepts the
// expired grant; the parent accepts every refusal row.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {dedicatedBuffer} from '../src/staging-buffer.ts';
import {recordHash} from '../src/hash.ts';
import {STORE_LINE_VERSIONS} from '../src/store.ts';
import {replayHeldWithCombinedOwner} from '../src/replay-held-combined-owner.ts';
import {openHeldHistoryFacts} from '../src/history-facts-held-owner.ts';
import {createLocalDomain,createLocalOwner,openLocalOwner} from '../src/owner.ts';
import {openHistoryStore} from '../src/store.ts';
import {loadOwnerKeyFile,ownerKeyPathFor} from '../src/signer.ts';
import {anchorHead,localAnchorLog,anchorsPathFor} from '../src/anchor.ts';
import {tracked} from './support/tmp.mjs';

const here=path.dirname(fileURLToPath(import.meta.url)),root=path.resolve(here,'../../..');
const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-3a-origin-')));
const shared=e=>e instanceof Error&&e.message==='OWNER_LEDGER_SHARED_BACKING'&&e.code===undefined&&e.detail===undefined&&!Object.hasOwn(e,'position');
const ledger3a=()=>new OwnerMemoryLedger({stage3A:true});
/** A view of Node's shared pool (a short Buffer.from), and a full-span view forged over that same pool store. */
const poolView=s=>{const b=Buffer.from(s);assert.ok(b.byteLength<b.buffer.byteLength,'Buffer.from of a short string is a pool subview here');return b;};

test('A1: two ordinary pool subviews in separate providers are refused at the first sample (OWNER_LEDGER_SHARED_BACKING, no position)',()=>{
  const l=ledger3a();l.register('a',()=>[poolView('aaaa')],'buffers');l.register('b',()=>[poolView('bbbb')],'buffers');
  assert.throws(()=>l.sample(),shared);
});
test('A1: a full-span view over the same unregistered pool store is refused (an arbitrary full-length view cannot declare its backing dedicated)',()=>{
  const forged=new Uint8Array(poolView('cccc').buffer);assert.equal(forged.byteLength,forged.buffer.byteLength,'full span');
  const l=ledger3a();l.register('forged',()=>[forged],'buffers');assert.throws(()=>l.sample(),shared);
  const s=ledger3a();assert.throws(()=>s.withScratch('',[forged],()=>assert.fail('the operation must not run')),shared);
});
// 3A fix H4 (blind review 3A-01, finding 4; PSEUDOCODE-06 A1: "Bare gateway {buffer} records refer to a live checked borrow.
// A bare record alone supplies no grant."): this row expected a fresh bare record of a dedicated store to pass; it now
// refuses. A bare record passes only while a whole owner of its store is live (here a provider showing the whole view).
test('A1: a bare record alone is refused, even naming a dedicated store; with a live whole owner it is accepted; a bare record of the pool is refused',()=>{
  const fresh=ledger3a();fresh.register('bare',()=>[{buffer:dedicatedBuffer(24).buffer}],'buffers');assert.throws(()=>fresh.sample(),shared);
  const w=dedicatedBuffer(24),ok=ledger3a();ok.register('owner',()=>[w],'buffers');ok.register('bare',()=>[{buffer:w.buffer}],'buffers');ok.sample();
  const bad=ledger3a();bad.register('bare',()=>[{buffer:poolView('dddd').buffer}],'buffers');assert.throws(()=>bad.sample(),shared);
});
test('A1: live dedicated whole, subview and alias are accepted; the store is counted once, on the same line as the option-off twin',()=>{
  const run=l=>{const w=dedicatedBuffer(64),alias=new Uint8Array(w.buffer);l.register('owner',()=>[w],'tables');
    const inside=l.withScratch('',[w.subarray(8,16),alias],()=>[l.sample(),l.classifiedAllocationSamples().current]);
    return [inside,l.sample(),l.classifiedBacking().totals];};
  const got=run(ledger3a()),twin=run(new OwnerMemoryLedger());
  assert.deepEqual(got,twin);assert.equal(got[0][0].trackedOwnedBackingBytes,64);assert.equal(got[0][0].ownedAndScratchBackingBytes,64);assert.equal(got[0][1].tables,64);
});
test('A1: a fresh scratch-only whole allocation works, and its subviews while it is shown',()=>{
  const l=ledger3a(),w=dedicatedBuffer(32);
  const r=l.withScratch('',[w],()=>l.withScratch('',[w.subarray(4,8)],()=>l.sample()));
  assert.equal(r.activeScratchBackingBytes,32);
});
test('A1: an expired grant is refused: a subview offered again after its whole owner (a temporary provider, a scratch scope) was released',()=>{
  const l=ledger3a(),w=dedicatedBuffer(48),sub=w.subarray(0,4);
  assert.equal(l.withProvider(()=>[w],()=>l.withScratch('',[sub],()=>'live'),'tables'),'live');
  assert.throws(()=>l.withScratch('',[sub],()=>assert.fail('the operation must not run')),shared);
  const s=dedicatedBuffer(16),part=s.subarray(1);
  assert.equal(l.withScratch('',[s],()=>l.withScratch('',[part],()=>'live')),'live');
  assert.throws(()=>l.withScratch('',[part],()=>assert.fail('the operation must not run')),shared);
  const p=dedicatedBuffer(8),half=p.subarray(4);let held=[p];l.register('changing',()=>held,'tables');l.sample();
  l.withScratch('',[half],()=>{});held=[];l.sample();
  assert.throws(()=>l.withScratch('',[half],()=>assert.fail('the operation must not run')),shared,'a registered provider that dropped the store no longer grants it');
});
test('A1: a pooled view in a scratch scope is refused before the operation runs and leaves no scratch row behind',()=>{
  const l=ledger3a();let ran=false;
  assert.throws(()=>l.withScratch('',[poolView('eeee')],()=>{ran=true;}),shared);
  assert.equal(ran,false);assert.equal(l.sample().activeScratchScopes,0);
});
test('A1 scope: a ledger with the option off keeps head behavior for the same pool, forged and expired views',()=>{
  const l=new OwnerMemoryLedger(),w=dedicatedBuffer(8);
  l.register('a',()=>[poolView('ffff')],'buffers');l.register('forged',()=>[new Uint8Array(poolView('gggg').buffer)],'buffers');l.sample();
  l.withProvider(()=>[w],()=>{},'tables');l.withScratch('',[w.subarray(2)],()=>{});
});
function budgetHistory(){
  const events=JSON.parse(fs.readFileSync(path.join(root,'conformance/v2-regenerated/histories/budget-set-v2.json'),'utf8'));
  let previousHash=null;const file=path.join(temp(),'budget.jsonl');
  fs.writeFileSync(file,events.map((event,position)=>{const next=recordHash(previousHash,event,position);const row={version:STORE_LINE_VERSIONS['irontrellis-event/2'],previousHash,event,recordHash:next};previousHash=next;return JSON.stringify(row);}).join('\n')+'\n');
  return file;
}
let tick=1000;const now=()=>++tick;
async function anchoredHistory(){
  const historyFile=path.join(temp(),'history.jsonl'),config={historyFile,owner:'owner',controller:'controller',now,witness:false,domain:createLocalDomain()};
  const owner=await createLocalOwner(config);for(let i=0;i<5;i++)await owner.createAgent({id:'agent:'+i});await owner.flush();owner.close();
  const key=loadOwnerKeyFile(ownerKeyPathFor(historyFile)),store=openHistoryStore(historyFile,{signer:key});
  await anchorHead(store,key,localAnchorLog(anchorsPathFor(historyFile)),{id:'event:anchor:1',anchoredAt:now()});store.close();
  const again=openLocalOwner(config);await again.createAgent({id:'agent:after-anchor'});await again.flush();again.close();
  return historyFile;
}
test('A1 healthy: real combined replays (bodies in memory and on disk) and held facts with anchors run on a stage-3A ledger with no refusal',async()=>{
  for(const budget of [undefined,0]){const fd=fs.openSync(budgetHistory(),'r');
    try{const l=ledger3a(),replay=replayHeldWithCombinedOwner(fd,{memoryLedger:l,plannedRoots:[0],storeOptions:{tempParent:temp(),...(budget===undefined?{}:{bodyBudgetBytes:budget})}});
      replay.withRead(()=>l.sample());replay.memoryInputs();replay.recordView?.close();l.close();assert.equal(l.closeOutcome().disposition,'INELIGIBLE');}
    finally{fs.closeSync(fd);}}
  const h=await anchoredHistory(),fd=fs.openSync(h,'r'),afd=fs.openSync(h+'.anchors','r');
  try{const l=ledger3a(),facts=openHeldHistoryFacts({history:{fd,size:fs.fstatSync(fd).size},companions:{anchors:{fd:afd,size:fs.fstatSync(afd).size,label:h+'.anchors'},pin:{bytes:fs.readFileSync(h+'.head'),label:h+'.head'}},witness:false},{memoryLedger:l,workParent:temp()});
    facts.identity();facts.capacity();facts.memory();facts.close();l.close();assert.deepEqual({...l.closeOutcome()},{disposition:'ELIGIBLE',errors:[]});}
  finally{fs.closeSync(fd);fs.closeSync(afd);}
});
