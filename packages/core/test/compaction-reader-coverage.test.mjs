import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { tracked } from "./support/tmp.mjs";

const { createLocalOwner, createLocalDomain, openLocalOwner } = await import('../src/owner.ts');
const { openHistoryStore } = await import('../src/store.ts');
const { readSnapshotFiles } = await import('../src/snapshot.ts');
const { signerFromKeyPair } = await import('../src/signer.ts');
const { keyPairFromPrivateKey } = await import('../src/crypto/suites.ts');
const { authorizeControlEvent } = await import('../src/index.ts');
const { ownerKeyDigest } = await import('../src/owner-keys.ts');
const { stateRootOf } = await import('../src/state-records.ts');
const pair=(id,n)=>keyPairFromPrivateKey('ed25519',id,`0x${n.toString(16).padStart(64,'0')}`);
const keys=[pair('owner:1',0xe101),pair('owner:2',0xe102),pair('owner:3',0xe103)];
const pub=p=>({keyId:p.keyId,scheme:p.scheme,credential:p.credential});
const S=p=>signerFromKeyPair(p);

async function fixture(t,n,policy,commitNext=false){
 const dir=tracked(mkdtempSync(join(tmpdir(),'compaction-readers-')));t.after(()=>rmSync(dir,{recursive:true,force:true}));
 let tick=1000;const config={historyFile:join(dir,'history.jsonl'),domain:createLocalDomain(),owner:'operator',controller:'host',now:()=>++tick,witness:false,nextKey:false,signer:S(keys[0]),coOwnerKeys:keys.slice(1,n).map(pub),ownerPolicy:policy};
 const handle=await createLocalOwner({...config,authorize:async prepared=>Promise.all(keys.slice(1,n).map(k=>authorizeControlEvent(S(k),prepared)))});
 await handle.createAgent({id:'initial'});
 if(commitNext){const prepared=await handle.prepareControlEvent({type:'OWNER_KEYS_ROTATED',data:{ownerKeys:keys.slice(0,n).map(pub),nextKeyDigests:[ownerKeyDigest(pub(keys[2]))],ownerPolicy:policy}});await handle.submitControlEvent(prepared,[await authorizeControlEvent(S(keys[0]),prepared)]);}
 const head=handle.verify().head,root=handle.stateRoot();
 const prepared=await handle.prepareControlEvent({type:'STATE_CHECKPOINT',data:{checkpointId:'all-readers',derivationVersion:'irontrellis-state/2',head:{hash:head.hash,position:head.position},stateRoot:root.stateRoot,recordCount:root.recordCount,projectionHead:root.projectionHead}});
 await handle.submitControlEvent(prepared,await Promise.all(keys.slice(0,n).map(k=>authorizeControlEvent(S(k),prepared))));
 return {handle,config,path:config.historyFile};
}
function verifyReaders(path,readers){
 const full=openHistoryStore(path,{trust:'FULL_REPLAY',witness:false});const expected={head:full.state().head.hash,root:stateRootOf(full.state()).root};full.close();
 for(const key of readers){const store=openHistoryStore(path,{trust:'CHECKPOINT_RESUME',witness:false,signer:S(key)});assert.equal(store.loadedBy(),'CHECKPOINT_RESUME',key.keyId);assert.equal(store.state().head.hash,expected.head);assert.equal(stateRootOf(store.state()).root,expected.root);store.close();}
}

test('shared cache: a K1 pin must not replace a K1+K2 checkpoint at the 255/256/257 boundary',{timeout:300000},async t=>{
 const f=await fixture(t,2,{threshold:1,byType:{STATE_CHECKPOINT:2}});t.after(()=>f.handle.close());
 await f.handle.rotateOwnerPolicy({ownerPolicy:{threshold:1}});
 const base=readFileSync(`${f.path}.state`);let i=0;
 while((readSnapshotFiles(f.path)?.journal.length??0)<255){await f.handle.createAgent({id:`boundary:${i++}`});assert.ok(i<300,'journal did not grow');}
 for(const expected of [255,256]){assert.equal(readSnapshotFiles(f.path).journal.length,expected);verifyReaders(f.path,keys.slice(0,2));await f.handle.createAgent({id:`boundary:${i++}`});}
 assert.equal(readSnapshotFiles(f.path).journal.length,256,'overflow must leave the existing bounded journal');
 assert.deepEqual(readFileSync(`${f.path}.state`),base);verifyReaders(f.path,keys.slice(0,2));
});

test('shared cache: a valid K1+K2 checkpoint must not replace a K1+K2+K3 root',{timeout:300000},async t=>{
 const f=await fixture(t,3,{threshold:1,byType:{STATE_CHECKPOINT:2}});f.handle.close();
 const base=readFileSync(`${f.path}.state`);
 const writer=openLocalOwner({...f.config,authorize:async prepared=>[await authorizeControlEvent(S(keys[1]),prepared)]});t.after(()=>writer.close());let i=0;
 while((readSnapshotFiles(f.path)?.journal.length??0)<255){await writer.createAgent({id:`quorum:${i++}`});assert.ok(i<300,'journal did not grow');}
 assert.equal(readSnapshotFiles(f.path).journal.length,255);verifyReaders(f.path,keys);
 await writer.createAgent({id:`quorum:${i++}`});assert.equal(readSnapshotFiles(f.path).journal.length,256);
 verifyReaders(f.path,keys);
 await writer.checkpoint();
 assert.deepEqual(readFileSync(`${f.path}.state`),base);assert.equal(readSnapshotFiles(f.path).journal.length,256);verifyReaders(f.path,keys);
});

test('shared cache: a retained reader survives key rotation followed by overflow',{timeout:300000},async t=>{
 const f=await fixture(t,2,{threshold:1,byType:{STATE_CHECKPOINT:2},recovery:'COMMITTED_NEXT_KEYS'},true);t.after(()=>f.handle.close());
 await f.handle.rotateOwnerPolicy({ownerPolicy:{threshold:1,recovery:'COMMITTED_NEXT_KEYS'}});
 const base=readFileSync(`${f.path}.state`);let i=0;
 while((readSnapshotFiles(f.path)?.journal.length??0)<255){await f.handle.createAgent({id:`rotation:${i++}`});assert.ok(i<300,'journal did not grow');}
 verifyReaders(f.path,keys.slice(0,2));
 await f.handle.recoverOwnerKeys({revealed:[S(keys[2])],keepOwnerKeys:['owner:1'],nextPublicKeys:[pair('future',0xe104).credential]});
 assert.equal(readSnapshotFiles(f.path).journal.length,256);
 await f.handle.createAgent({id:'after-rotation-overflow'});
 assert.deepEqual(readFileSync(`${f.path}.state`),base);
 assert.equal(readSnapshotFiles(f.path).journal.length,256);
 verifyReaders(f.path,[keys[0]]);
});

test('shared cache: a busy writer lock prevents a cold reader from replacing the existing root',async t=>{
 const f=await fixture(t,2,{threshold:1,byType:{STATE_CHECKPOINT:2}});t.after(()=>f.handle.close());
 const base=readFileSync(`${f.path}.state`), journal=readFileSync(`${f.path}.state.journal`);
 const lockHolder=openHistoryStore(f.path,{witness:false,trust:'CHECKPOINT_RESUME',signer:S(keys[0])});t.after(()=>lockHolder.close());
 const other=pair('unrelated',0xe199);
 lockHolder.withExclusiveWriter(()=>{
  const cold=openHistoryStore(f.path,{witness:false,trust:'CHECKPOINT_RESUME',signer:S(other)});
  assert.equal(cold.loadedBy(),'FULL_REPLAY');cold.close();
  assert.deepEqual(readFileSync(`${f.path}.state`),base);assert.deepEqual(readFileSync(`${f.path}.state.journal`),journal);
 });
 verifyReaders(f.path,keys.slice(0,2));
});

test('coverage diagnostic distinguishes an all-reader base from a K1-only base without changing either', {timeout:60000}, async t=>{
 const { snapshotReaderCoverage }=await import('../src/cache-coverage.ts');
 const f=await fixture(t,2,{threshold:1,byType:{STATE_CHECKPOINT:2}});t.after(()=>f.handle.close());
 const statePath=`${f.path}.state`,journalPath=`${f.path}.state.journal`;
 let base=readFileSync(statePath),journal=readFileSync(journalPath);
 let report=snapshotReaderCoverage(f.path);
 assert.deepEqual(report.readers.map(x=>[x.keyId,x.result]),[['owner:1','CHECKPOINT_RESUME'],['owner:2','CHECKPOINT_RESUME']]);
 assert.deepEqual(readFileSync(statePath),base);assert.deepEqual(readFileSync(journalPath),journal);
 await f.handle.rotateOwnerPolicy({ownerPolicy:{threshold:1}});await f.handle.checkpoint();
 rmSync(statePath,{force:true});rmSync(journalPath,{force:true});
 const seed=openHistoryStore(f.path,{trust:'CHECKPOINT_RESUME',witness:false,signer:S(keys[0])});seed.close();
 base=readFileSync(statePath);journal=readFileSync(journalPath);
 report=snapshotReaderCoverage(f.path);
 assert.deepEqual(report.readers.map(x=>[x.keyId,x.result]),[['owner:1','CHECKPOINT_RESUME'],['owner:2','FULL_REPLAY']]);
 assert.deepEqual(readFileSync(statePath),base);assert.deepEqual(readFileSync(journalPath),journal);
});

test('CLI status --cache-coverage reports a separate point-in-time reader result', {timeout:60000}, async t=>{
 const { spawnSync }=await import('node:child_process');
const { spawnSyncBounded }=await import('./support/bounded-child.mjs'); // MR-475 addendum: bounded, the hang named
 const f=await fixture(t,2,{threshold:1,byType:{STATE_CHECKPOINT:2}});t.after(()=>f.handle.close());
 const { fileURLToPath }=await import('node:url');
 const cli=fileURLToPath(new URL('../../cli/bin/irontrellis.mjs',import.meta.url));
 const run=(...args)=>spawnSyncBounded(process.execPath,[cli,...args],{encoding:'utf8',env:{...process.env,NO_COLOR:'1'}}, 60_000);
 const ordinary=run('status','--history',f.path,'--json');assert.equal(ordinary.status,0,ordinary.stderr);assert.equal(JSON.parse(ordinary.stdout).snapshotReaderCoverage,undefined);
 const result=run('status','--history',f.path,'--json','--cache-coverage');assert.equal(result.status,0,result.stderr);
 const value=JSON.parse(result.stdout).snapshotReaderCoverage;assert.equal(value.status,'OBSERVED');
 assert.deepEqual(value.readers.map(x=>[x.keyId,x.result]),[['owner:1','CHECKPOINT_RESUME'],['owner:2','CHECKPOINT_RESUME']]);
 const text=run('status','--history',f.path,'--cache-coverage');assert.equal(text.status,0,text.stderr);assert.match(text.stdout,/snapshot reader coverage.*point-in-time/);
});

test('coverage diagnostic reports an absent cache without creating one', async t=>{
 const { snapshotReaderCoverage }=await import('../src/cache-coverage.ts');
 const { existsSync }=await import('node:fs');
 const f=await fixture(t,2,{threshold:1,byType:{STATE_CHECKPOINT:2}});t.after(()=>f.handle.close());
 const statePath=`${f.path}.state`,journalPath=`${f.path}.state.journal`;
 rmSync(statePath,{force:true});rmSync(journalPath,{force:true});
 const report=snapshotReaderCoverage(f.path);
 assert.deepEqual(report.readers.map(x=>x.result),['FULL_REPLAY','FULL_REPLAY']);
 assert.equal(existsSync(statePath),false);assert.equal(existsSync(journalPath),false);
});
