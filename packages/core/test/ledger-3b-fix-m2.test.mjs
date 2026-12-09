// MEM-01 3B slice-A review, finding Medium 2 (REVIEW-3B-SLICE-A-01): a page notification (a page pool's change observer)
// must never leave a released lease usable or a selector split half committed.
// Rows (each in the checked build, this process, and in the production build, a child with the inert seams):
//  LEASE   an observer sees the committed store set (4,096 bytes after the add, 0 after the drop); when it throws on a
//          release, the release is complete: the handle is refused, its view too, a second release is refused, and the
//          slot's next owner is live.
//  GROW    an observer that throws on a chunk add: the allocation fails and leaves no page or chunk behind.
//  SPLIT   SelectorIndex's split around its commit point (the splice that installs the replacement pages): a failure before
//          it (the chunk add's notification, or the ledger's preparation sample) keeps the 204 rows and releases the
//          replacement; a notification failure after it completes the install (205 rows, every row findable, 2 pages and 2
//          live leases, the displaced page released, the version moved) and then reports the error.
// Red on the parent (M4 commit): the observer sees 0 then 4,096; in the production build the released handle stays usable
// and a second release is accepted; the post-commit split leaves size 204, 3 live leases for 2 pages.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import { spawnSyncBounded } from './support/bounded-child.mjs'; // MR-475 addendum: bounded, the hang named
import {observe} from './support/fix-m2-probe.mjs';

const EXPECTED={
  seenOnAddAndDrop:[4096,0],
  releaseError:'VERSION_NOTIFICATION',staleHandleRefused:'SLAB_SLOT_RELEASED',staleViewRefused:'SLAB_SLOT_RELEASED',secondReleaseRefused:'SLAB_SLOT_RELEASED',freshLive:true,liveAfter:2,
  growError:{message:'ADD_NOTIFICATION',cleanup:['ADD_NOTIFICATION']},afterGrowError:{allocatedBytes:0,liveSlots:0,nextAllocates:4096},
  splitPrepare:{error:'PREPARE_NOTIFICATION',size:204,pages:1,liveSlots:1,chunks:1,allocatedBytes:4096,findable:204},
  splitSample:{error:'BEFORE_INSTALL_SAMPLE',size:204,pages:1,liveSlots:1,chunks:1,allocatedBytes:4096,findable:204},
  splitInstall:{error:'INSTALL_VERSION',size:205,pages:2,liveSlots:2,chunks:1,allocatedBytes:4096*4,findable:205,versionMoved:true,
    afterNextInsert:{size:206,pages:2,liveSlots:2,chunks:1,allocatedBytes:4096*4,findable:206}},
};

test('checked build (test seams): LEASE, GROW and SPLIT around the commit point',()=>{
  assert.deepEqual(observe(),EXPECTED);
});

test('production build (inert seams): LEASE, GROW and SPLIT around the commit point',()=>{
  const inert=new URL('../src/seams-inert.ts',import.meta.url).href,probe=new URL('./support/fix-m2-probe.mjs',import.meta.url).href;
  const code=`import {registerHooks} from 'node:module';
let served=0;
registerHooks({resolve(specifier,context,next){if(specifier==='#test-seams'){served++;return {url:${JSON.stringify(inert)},shortCircuit:true};}return next(specifier,context);}});
const {observe}=await import(${JSON.stringify(probe)});const {SEAMS_LIVE}=await import(${JSON.stringify(inert)});
console.log(JSON.stringify({served:served>0,seamsLive:SEAMS_LIVE,observed:observe()}));`;
  const child=spawnSyncBounded(process.execPath,['--experimental-strip-types','--no-warnings','--input-type=module','-e',code],{encoding:'utf8',timeout:60_000,env:{...process.env,NODE_OPTIONS:''}});
  assert.equal(child.status,0,child.stdout+child.stderr);
  const got=JSON.parse(child.stdout.trim().split('\n').pop());
  assert.equal(got.served,true,'the inert seams were served');assert.equal(got.seamsLive,false);
  assert.deepEqual(got.observed,EXPECTED);
});
