// MEM-01 3B slice-A review, finding Medium 3 (REVIEW-3B-SLICE-A-01): the stage-3A slab provider must not keep the first
// scratch scope's context, and a closed pool's stores must not stay reachable from the ledger.
// Rows (the ledger is kept alive throughout; collection is checked with WeakRefs after forced GC):
//  FIRST   two equivalent scopes, each with a 4 MiB fallback slot and a callback-captured payload: once both scopes have
//          ended, all four are collectible (the first scope's too), before and after close, on stage-3A and option-off
//          ledgers.
//  RESERVE the provider registered by an empty scope; a later scope takes a small slab: after close the slab's store is
//          collectible without a further audit, and the census reports 0.
// Red on the parent (M2 commit): on the stage-3A ledger the first scope's 4 MiB store and payload stay alive after the
// scope and after close (the provider closures share withScratchSlots' context); the closed pool's slab stays alive until
// a later audit refreshes the provider's snapshot.
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import v8 from 'node:v8';
import vm from 'node:vm';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
v8.setFlagsFromString('--expose-gc');
const gc=vm.runInNewContext('gc');
const tick=()=>new Promise(r=>setTimeout(r,5));
/** Several rounds of a new task, then a full collection (a WeakRef keeps its target alive to the end of the job that last
 * dereferenced it). */
async function collect(){for(let i=0;i<6;i++){await tick();gc();}await tick();}
const alive=refs=>refs.map(r=>r.deref()!==undefined);

test('control: the collection check sees an unreferenced 4 MiB store go',async()=>{
  let ab=new ArrayBuffer(4*1024*1024);const ref=new WeakRef(ab);ab=undefined;await collect();assert.deepEqual(alive([ref]),[false]);
});

/** One scope with a 4 MiB slot (a counted fallback) and a payload object captured by its callback. */
function run(l){let store,marker;{const payload={salt:5};marker=new WeakRef(payload);
  l.withScratchSlots('',[4*1024*1024],'buffers',([v])=>{v[0]=payload.salt;store=new WeakRef(v.buffer);});}
  return [store,marker];}

for(const stage3A of [true,false]){
  test('FIRST '+(stage3A?'stage-3A':'option-off')+': the first scope\'s fallback store and callback payload are collectible after the scope, with the ledger alive',async()=>{
    const l=new OwnerMemoryLedger({stage3A});
    const first=run(l),second=run(l);await collect();
    const afterScopes=alive([...first,...second]);
    l.close();await collect();
    const afterClose=alive([...first,...second]);
    const c=l.slabCensus();
    assert.deepEqual({afterScopes,afterClose,slabBytes:c.slabBytes,liveFallbackBytes:c.liveFallbackBytes},
      {afterScopes:[false,false,false,false],afterClose:[false,false,false,false],slabBytes:0,liveFallbackBytes:0});
    assert.ok(l,'the ledger is still alive here');
  });
}

test('RESERVE stage-3A: after close, a small slab taken after an empty first scope is collectible without a further audit',async()=>{
  const l=new OwnerMemoryLedger({stage3A:true});
  l.withScratchSlots('',[],'buffers',()=>{});
  let ref;l.withScratchSlots('',[127],'buffers',([v])=>{ref=new WeakRef(v.buffer);});
  await collect();const beforeClose=alive([ref]);
  l.close();await collect();
  assert.deepEqual({beforeClose,afterClose:alive([ref]),slabBytes:l.slabCensus().slabBytes,ownedAfter:l.sample().trackedOwnedBackingBytes},
    {beforeClose:[true],afterClose:[false],slabBytes:0,ownedAfter:0});
  assert.ok(l,'the ledger is still alive here');
});
