import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, readFileSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createDemoCase } from '../dist/demo.js';
import { createGateway } from '../dist/gateway.js';
import { openHistoryStore } from '../../core/dist/store.js';
import { storeCounters, resetStoreCountersForTests } from '@ramex-labs/irontrellis/test-seams'; // TEST-SEAMS-01: test-only
import { stateRootOf } from '../../core/dist/state-records.js';
import { tracked } from "./support/tmp.mjs";
// f21 round 3: Windows has no signals; a process killed there ends with no signal and a non-zero status.
const killedBySignal = (result, message) => process.platform === "win32" ? assert.ok(result.signal === "SIGKILL" || (result.signal === null && result.status !== 0), message ?? "killed") : assert.equal(result.signal, "SIGKILL", message);

test('runtime-only growth keeps the signed base and bounded journal, and repeated opens do not rewrite it', {timeout: 600000}, async t => {
 const dir=tracked(mkdtempSync(join(tmpdir(),'compaction-root-runtime-'))); t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const f=await createDemoCase(join(dir,'case'),{mode:'per-call',recordCalls:true});
 const g=await createGateway({...f.config,local:f.local}); t.after(()=>g.close());
 const path=f.local.historyFile, base=readFileSync(path+'.state'); let max=0, firstFrozen; const seen=new Set();
 for(let i=1;i<=95;i++) {
   const result=await g.run('create_incident_ticket',{title:`compaction ${i}`});
   assert.equal(result.status,'FORWARDED',JSON.stringify({i,result}));
   const b=readFileSync(path+'.state');
   assert.deepEqual(b,base,`signed base replaced at call ${i}`);
   const n=readFileSync(path+'.state.journal','utf8').split('\n').filter(Boolean).length;
   assert.ok(n<=256,`journal overflow at ${i}: ${n}`); max=Math.max(max,n); seen.add(n);
   if(n>=254 && firstFrozen===undefined) firstFrozen={i,n};
 }
 // Pooled execution may retain an earlier bounded journal and replay the file tail. When it
 // grows to the boundary, still require both pre-overflow values to have been observed.
 assert.ok(max<=256,`journal exceeded the limit: ${max}`);
 if (firstFrozen !== undefined) assert.ok(seen.has(255) && seen.has(256),`missing pre-overflow boundary: ${[...seen]}`);
 assert.ok(readFileSync(path,'utf8').split('\n').filter(Boolean).length > JSON.parse(base).position + 258,'history did not cross the 257th record after base');
 const before=statSync(path+'.state',{bigint:true}), journal=readFileSync(path+'.state.journal');
 resetStoreCountersForTests();
 for(let i=0;i<3;i++){const s=openHistoryStore(path,{trust:'CHECKPOINT_RESUME',witness:false}); s.state(); s.close();}
 assert.equal(storeCounters.snapshotRebuilds,0,'fresh opens rewrote a signed snapshot');
 const after=statSync(path+'.state',{bigint:true});
 assert.equal(after.ino,before.ino); assert.deepEqual(readFileSync(path+'.state'),base); assert.deepEqual(readFileSync(path+'.state.journal'),journal);
 const resumed=openHistoryStore(path,{trust:'CHECKPOINT_RESUME',witness:false});
 const full=openHistoryStore(path,{trust:'FULL_REPLAY',witness:false});
 assert.equal(resumed.state().head.hash,full.state().head.hash);
 assert.equal(stateRootOf(resumed.state()).root,stateRootOf(full.state()).root);
 t.diagnostic(JSON.stringify({max,firstFrozen,rebuilds:storeCounters.snapshotRebuilds,loadedBy:resumed.loadedBy()})); resumed.close(); full.close();
 // Kill a separate checkpoint writer after the base rename, before the checkpoint journal is installed.
 const worker=fileURLToPath(new URL('./checkpoint-crash-worker.mjs',import.meta.url));
 const killed=spawnSync(process.execPath,['--experimental-strip-types',worker,path,JSON.stringify(f.local.domain)],{encoding:'utf8',timeout:30000});
 killedBySignal(killed, `${killed.stdout}\n${killed.stderr}`);
 assert.match(killed.stdout,/CUT base-replaced/);
 const crashRead=openHistoryStore(path,{trust:'CHECKPOINT_RESUME',witness:false});
 const crashFull=openHistoryStore(path,{trust:'FULL_REPLAY',witness:false});
 assert.equal(crashRead.state().head.hash,crashFull.state().head.hash);
 assert.equal(stateRootOf(crashRead.state()).root,stateRootOf(crashFull.state()).root);
 crashRead.close(); crashFull.close();
 // An explicit owner checkpoint provides a new acceptable root after the first overflow.
 await f.owner.checkpoint();
 const afterCheckpoint=readFileSync(path+'.state');
 assert.notDeepEqual(afterCheckpoint,base,'checkpoint did not advance the cached base');
 for(let i=96;i<=190;i++) {
   const result=await g.run('create_incident_ticket',{title:`compaction ${i}`});
   assert.equal(result.status,'FORWARDED',JSON.stringify({i,result}));
   assert.ok(readFileSync(path+'.state.journal','utf8').split('\n').filter(Boolean).length<=256);
 }
 assert.deepEqual(readFileSync(path+'.state'),afterCheckpoint,'second overflow replaced the checkpoint base');
 const again=openHistoryStore(path,{trust:'CHECKPOINT_RESUME',witness:false});
 const replay=openHistoryStore(path,{trust:'FULL_REPLAY',witness:false});
 assert.equal(again.state().head.hash,replay.state().head.hash);
 assert.equal(stateRootOf(again.state()).root,stateRootOf(replay.state()).root);
 again.close(); replay.close(); f.owner.close();
});
