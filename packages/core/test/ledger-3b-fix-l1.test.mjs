// MEM-01 3B slice-A review, finding Low 1 (REVIEW-3B-SLICE-A-01): the 256 KiB bound on the untracked empty slab reserve of
// an option-off ledger (D40-S3a-1) must hold for every line the typed slot API accepts. The smaller of the two fixes the
// review offers is taken: the API accepts the two slot lines only (SlotLine: buffers, staging) and refuses any other.
// Rows:
//  LINES  every backing line is offered every width with two slabs in use at once: buffers and staging are accepted, the
//         other four are refused (RangeError OWNER_LEDGER_SLOT_LINE) before any slot is taken; after release the reserve is
//         one empty slab per width on each accepted line, 262,144 bytes exactly, untracked, on 2 partitions.
//  NONE   a refused line leaves no slab, scope or fallback behind and the ledger stays usable.
// Red on the parent (M8 commit): tables, bodiesInMemory, commandTables and unclassified are accepted; the reserve reaches
// 6 lines x 8 widths x 16 KiB = 786,432 bytes, untracked.
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';

const SLAB=16*1024,WIDTHS=[16,32,64,128,256,512,1024,2048];
const ALL=['tables','bodiesInMemory','buffers','staging','commandTables','unclassified'];
const fill=width=>Array.from({length:SLAB/width+1},()=>width===16?'x':'y'.repeat(width));

test('LINES option-off: every accepted line, every width, two slabs in use: the reserve stays at 256 KiB; other lines are refused',()=>{
  const l=new OwnerMemoryLedger(),outcome={};
  for(const line of ALL){
    let accepted=true;
    for(const width of WIDTHS){
      try{l.withScratchSlots('',fill(width),line,views=>{assert.equal(new Set(views.map(v=>v.buffer)).size,2);});}
      catch(e){accepted=e instanceof RangeError&&e.message==='OWNER_LEDGER_SLOT_LINE'?'refused':e.message;break;}
    }
    outcome[line]=accepted;
  }
  const c=l.slabCensus(),s=l.sample();
  assert.deepEqual({outcome,reserveBytes:c.reserveBytes,partitions:c.partitions,liveSlotBytes:c.liveSlotBytes,owned:s.trackedOwnedBackingBytes,scratch:s.activeScratchBackingBytes},
    {outcome:{tables:'refused',bodiesInMemory:'refused',buffers:true,staging:true,commandTables:'refused',unclassified:'refused'},
     reserveBytes:2*WIDTHS.length*SLAB,partitions:2,liveSlotBytes:0,owned:0,scratch:0});
  l.close();
});

test('NONE: a refused line takes no slot, opens no scope and leaves the ledger usable (stage-3A and option-off)',()=>{
  for(const stage3A of [false,true]){
    const l=new OwnerMemoryLedger({stage3A});let ran=false;
    assert.throws(()=>l.withScratchSlots('t',['abc',64],'tables',()=>{ran=true;}),{name:'RangeError',message:'OWNER_LEDGER_SLOT_LINE'});
    const c=l.slabCensus(),v=l.snapshot();
    assert.deepEqual({ran,slabs:c.slabs,fallbacks:c.fallbackCount,scopes:v.scratchScopesObserved},{ran:false,slabs:0,fallbacks:0,scopes:0});
    assert.equal(l.withScratchSlots('',['ok'],'buffers',([v])=>v.toString()),'ok');
    l.close();
  }
});
