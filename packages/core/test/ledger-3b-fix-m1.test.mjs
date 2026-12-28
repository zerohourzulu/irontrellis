// MEM-01 3B slice-A review, finding Medium 1 (REVIEW-3B-SLICE-A-01): a stable read frame's cleanup. A failed settlement
// (an observer that throws while one of two page pools drops a deferred chunk) and a scratch unpin that throws must not
// replace the body's error, strand page storage or leave the process-wide page pin set for a later command.
// Rows:
//  SETTLE  two page pools settle at the end of a failing frame; the first pool's change observer throws. The body's
//          READ_FIRST stays primary with the observer's error attached; the page pin is clear; the second pool drains at
//          that frame end; the first pool's drop is retried and drains by the end of the next frame.
//  UNPIN   the scratch unpin throws after it has released the scratch pin: the page pin is still released, the body's error
//          stays primary (an exit-check failure first, then the unpin failure, in order), and a following command in the
//          same process (a fresh ledger and index) takes no pinned fallback page.
// Red on the parent (92a155a): SETTLE throws the observer's error instead of READ_FIRST and the second pool keeps its
// 4,096-byte chunk after another frame; UNPIN throws the unpin error, the page pin stays set and the following command
// takes a pinned fallback for every page it adds.
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {SlabPool,PageChunkPool,pageChunksPinned,unpinPageChunks} from '../src/slab-pool.ts';
import {SelectorIndex} from '../src/selector-index.ts';

const KINDS={'stage-3A':()=>new OwnerMemoryLedger({stage3A:true}),'option-off':()=>new OwnerMemoryLedger()};
const messages=list=>list===undefined?undefined:list.map(e=>e.message);
/** Leave no pin behind for the next row, even when a row fails (on the parent). */
function unpinAll(){while(pageChunksPinned())unpinPageChunks();}

/** The thrown value's message and attached cleanup messages (or the absence of a throw). */
function outcome(run){try{run();return {threw:false};}catch(e){return {threw:e.message,cleanup:messages(e.cleanupErrors)};}}

for(const [name,make] of Object.entries(KINDS)){
  test('SETTLE '+name+': two settling pools and a throwing observer: READ_FIRST stays primary, the pin is clear, both pools drain',()=>{
    const l=make();let arm=false;
    const a=new PageChunkPool(()=>{if(arm){arm=false;throw Error('SETTLE_OBSERVER');}}),b=new PageChunkPool();
    const pa=a.allocate(),pb=b.allocate();
    assert.equal(a.allocatedBytes,4096);assert.equal(b.allocatedBytes,4096);
    try{
      const failing=outcome(()=>l.withStableBacking(()=>{pa.release();pb.release();arm=true;throw Error('READ_FIRST');}));
      const afterFrame={pinned:pageChunksPinned(),secondPoolBytes:b.allocatedBytes};
      l.withStableBacking(()=>{});
      const afterNext={pinned:pageChunksPinned(),firstPoolBytes:a.allocatedBytes,firstPoolChunks:a.census().chunks,secondPoolBytes:b.allocatedBytes};
      // All observations in one comparison, so a failure shows every difference at once.
      assert.deepEqual({failing,afterFrame,afterNext},{
        failing:{threw:'READ_FIRST',cleanup:['SETTLE_OBSERVER']},
        afterFrame:{pinned:false,secondPoolBytes:0},
        afterNext:{pinned:false,firstPoolBytes:0,firstPoolChunks:0,secondPoolBytes:0}});
    }finally{unpinAll();a.close();b.close();l.close();}
  });

  test('UNPIN '+name+': a scratch unpin that throws releases the page pin; a following command takes no pinned fallback',()=>{
    const l=make(),original=SlabPool.prototype.unpin;let arm=true,failing,pinnedAfter,noBody,pinnedAfterNoBody;
    SlabPool.prototype.unpin=function(){original.call(this);if(arm){arm=false;throw Error('UNPIN_FAULT');}};
    try{
      failing=outcome(()=>l.withStableBacking(()=>{throw Error('READ_FIRST');}));pinnedAfter=pageChunksPinned();
      arm=true;noBody=outcome(()=>l.withStableBacking(()=>7));pinnedAfterNoBody=pageChunksPinned();
    }finally{SlabPool.prototype.unpin=original;l.close();}
    // A following command in the same process (pins left as the faulted frames left them): a fresh ledger, an index that
    // adds pages outside and inside frames.
    const next=new OwnerMemoryLedger({stage3A:true}),s=new SelectorIndex(undefined,next),key=i=>Buffer.from('k'+i),full=(r,q)=>Buffer.compare(key(r),q);
    try{
      for(let i=0;i<600;i++)s.insert(key(i),i,full);
      let inside;next.withStableBacking(()=>{inside=pageChunksPinned();assert.equal(s.find(key(5),full),5);});
      const following={pinnedFallbacks:s.pageCensus().pinnedFallbackCount,pinnedInsideItsFrame:inside,pinnedAfter:pageChunksPinned()};
      assert.ok(s.pageCount>1);
      assert.deepEqual({failing,pinnedAfter,noBody,pinnedAfterNoBody,following},{
        failing:{threw:'READ_FIRST',cleanup:['UNPIN_FAULT']},pinnedAfter:false,
        noBody:{threw:'UNPIN_FAULT',cleanup:undefined},pinnedAfterNoBody:false,
        following:{pinnedFallbacks:0,pinnedInsideItsFrame:true,pinnedAfter:false}});
    }finally{unpinAll();s.clear();next.close();}
  });
}

test('UNPIN stage-3A: an exit-check failure and an unpin failure are attached in order to the body error',()=>{
  const l=new OwnerMemoryLedger({stage3A:true}),original=SlabPool.prototype.unpin;let arm=false,check=false;
  l.register('observer',()=>{if(check)throw Error('EXIT_CHECK');return [];});
  SlabPool.prototype.unpin=function(){original.call(this);if(arm){arm=false;throw Error('UNPIN_FAULT');}};
  try{
    const failing=outcome(()=>l.withStableBacking(()=>{check=true;arm=true;throw Error('READ_FIRST');}));
    assert.deepEqual({failing,pinned:pageChunksPinned()},{failing:{threw:'READ_FIRST',cleanup:['EXIT_CHECK','UNPIN_FAULT']},pinned:false});
  }finally{SlabPool.prototype.unpin=original;check=false;unpinAll();l.close();}
});
