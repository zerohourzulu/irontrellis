// MEM-01 3B: the option-off slab reserve bound, D40-S3a-1 (Coordinator ruling: pin it with a test row).
// D40-S3a-1 (38e6c8e, S3a): on an option-off ledger the empty slab reserve is untracked. It is at most one 16 KiB slab per
// width per backing line in use, so 8 x 16 KiB per line, and the lines in use are 'buffers' and 'staging': at most
// 256 KiB in total. Rows:
//  SCAN    every withScratchSlots / withSlots call in Core and Gateway source names its line as a literal, and the lines
//          named are exactly buffers and staging (a third line would raise the total bound to 384 KiB).
//  CAP     on an option-off ledger, every width on both lines, with two slabs per width and line in use at once, then all
//          released: one empty slab per width and line remains, 256 KiB exactly, untracked; more churn does not raise it.
//  WORK    the moved sites' workloads on one option-off ledger: the reserve stays within 256 KiB, on at most two lines, at
//          most one empty slab per width and line, and it is untracked.
// Red controls (commit message): the per-line cap raised to two empty slabs per width (CAP and WORK fail), and one call
// site moved to a third line (SCAN fails).
import { fileURLToPath } from "node:url";
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {tracked} from './support/tmp.mjs';

const KiB=1024,SLAB=16*KiB,WIDTHS=[16,32,64,128,256,512,1024,2048],LINES_IN_USE=['buffers','staging'];
const PER_LINE=WIDTHS.length*SLAB,TOTAL=LINES_IN_USE.length*PER_LINE;
const here=path.dirname(fileURLToPath(import.meta.url)),root=path.resolve(here,'../../..');
const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-3b-slab-reserve-')));
function rng(seed){let s=seed>>>0||1;return()=>{s^=s<<13;s>>>=0;s^=s>>>17;s^=s<<5;s>>>=0;return s/4294967296;};}
/** The reserve figures of a census: total bytes, and per width the empty slabs (summed over the lines in use). */
function reserveOf(l){const c=l.slabCensus();return {bytes:c.reserveBytes,partitions:c.partitions,emptyPerWidth:c.classes.map(k=>k.stores.filter(s=>s.liveSlots===0).length),liveSlotBytes:c.liveSlotBytes};}
function assertBound(l,label){
  const r=reserveOf(l);
  assert.equal(r.liveSlotBytes,0,label+': no slot is live');
  assert.ok(r.partitions<=LINES_IN_USE.length,label+': slabs on '+r.partitions+' lines, more than the lines in use');
  r.emptyPerWidth.forEach((n,i)=>assert.ok(n<=r.partitions,label+': '+n+' empty slabs of width '+WIDTHS[i]+' on '+r.partitions+' lines (at most one per width per line)'));
  assert.ok(r.bytes<=r.partitions*PER_LINE,label+': reserve '+r.bytes+' > '+r.partitions+' x 8 x 16 KiB');
  assert.ok(r.bytes<=TOTAL,label+': reserve '+r.bytes+' > 256 KiB');
  const s=l.sample();assert.equal(s.trackedOwnedBackingBytes,0,label+': the reserve is untracked (owned)');assert.equal(s.activeScratchBackingBytes,0,label+': the reserve is untracked (scratch)');
  assert.equal(l.classifiedBacking().allocatedBytes,0,label+': the reserve is untracked (classified)');
  return r;
}

test('D40-S3a-1 SCAN: every slot call in Core and Gateway source names its line literally, and the lines named are exactly buffers and staging',()=>{
  const found=[],sources=[];
  const walk=d=>{for(const e of fs.readdirSync(d,{withFileTypes:true})){const p=path.join(d,e.name);if(e.isDirectory())walk(p);else if(/\.(ts|mts|mjs|js)$/.test(e.name))sources.push(p);}};
  for(const pkg of ['core','mcp-gateway'])walk(path.join(root,'packages',pkg,'src'));
  for(const file of sources){const text=fs.readFileSync(file,'utf8');
    for(const m of text.matchAll(/\b(withScratchSlots|withSlots)\s*(?:<[^>()]*>)?\(/g)){
      const rel=path.relative(root,file).split(path.sep).join('/'),before=text.slice(Math.max(0,m.index-40),m.index);
      // The call's text up to the operation (the first arrow): the line is the last quoted BackingLine literal there.
      const call=text.slice(m.index,m.index+400),head=call.slice(0,call.indexOf('=>')>0?call.indexOf('=>'):call.length);
      // The two definitions (their parameter line is typed), and the one forwarder: staging-buffer.ts withSlots passes its
      // caller's line through.
      if(/\bline\s*:\s*(BackingLine|SlotLine)/.test(head))continue;
      if(rel==='packages/core/src/staging-buffer.ts'&&/^withScratchSlots\(text,sources,line,operation(,then)?\)/.test(call)&&/ledger\.$/.test(before))continue;
      const lines=[...head.matchAll(/(['"])(tables|bodiesInMemory|buffers|staging|commandTables|unclassified)\1/g)].map(x=>x[2]);
      assert.equal(lines.length>0,true,rel+': a slot call without a literal line: '+head.slice(0,120));
      found.push({file:rel,line:lines.at(-1)});
    }
  }
  assert.ok(found.length>=10,'the scan found the moved call sites ('+found.length+')');
  const used=[...new Set(found.map(f=>f.line))].sort();
  assert.deepEqual(used,[...LINES_IN_USE].sort(),'lines in use by slot calls: '+JSON.stringify(found));
});

test('D40-S3a-1 CAP option-off: every width on both lines, two slabs each in use, then released: one empty slab per width and line, 256 KiB exactly, untracked',()=>{
  const l=new OwnerMemoryLedger();
  const fill=(line,width)=>Array.from({length:SLAB/width+1},()=>width===16?'x':'y'.repeat(width));
  // Each width needs one full slab plus one slot: two slabs of that width on that line are live at once.
  const nest=(i)=>{if(i===WIDTHS.length*LINES_IN_USE.length)return;const line=LINES_IN_USE[i%2],width=WIDTHS[i>>1];
    l.withScratchSlots('',fill(line,width),line,views=>{assert.equal(new Set(views.map(v=>v.buffer)).size,2,line+' '+width+': two slabs');nest(i+1);});};
  nest(0);
  const r=assertBound(l,'after the first release');
  assert.equal(r.partitions,2);assert.deepEqual(r.emptyPerWidth,WIDTHS.map(()=>2),'one empty slab per width on each of the two lines');
  assert.equal(r.bytes,TOTAL,'the reserve is the bound itself: 2 lines x 8 widths x 16 KiB');
  for(let round=0;round<3;round++)nest(0);
  assert.equal(assertBound(l,'after more churn').bytes,TOTAL,'churn does not raise the reserve');
  l.close();
});

test('D40-S3a-1 WORK option-off: the moved sites on one ledger keep the reserve within 256 KiB, on at most two lines, untracked',async()=>{
  const {SourceIntentIndex}=await import('../src/source-intent-index.ts');const {KnownRootMemo}=await import('../src/known-root-memo.ts');
  const {IndexedEventBacking}=await import('../src/indexed-event-backing.ts');const {encodeLine}=await import('../src/store.ts');const {FORMAT2}=await import('../src/s1/foundation.ts');
  const {createHash}=await import('node:crypto');
  const l=new OwnerMemoryLedger(),r=rng(31);
  const index=new SourceIntentIndex(temp(),l,()=>{},()=>{},()=>{}),memo=new KnownRootMemo(temp(),l),events=new IndexedEventBacking(temp(),()=>{},l);events.bindReplayMetadata();
  let previous=null;
  for(let i=0;i<1200;i++){const key='k'+Math.floor(r()*200)+'x'.repeat(Math.floor(r()*r()*2100));
    if(r()<0.6)index.set(key,'v'.repeat(Math.floor(r()*1900)));else index.delete(key);
    if(i%3===0)memo.set(Math.floor(r()*300),'0x'+createHash('sha256').update(String(i)).digest('hex'));
    if(i%10===0){const p=i/10,e={id:'event:r-'+p,type:'PRINCIPAL_CREATED',timestamp:1+p,data:{blob:'z'.repeat(Math.floor(r()*1800))}};const line=encodeLine(FORMAT2,previous,e,p);events.append(e);events.registerHash(line.recordHash);events.registerPosition(e.id,p);events.commit(createHash('sha256').update(line.bytes).digest());previous=line.recordHash;}
    if(i%100===99)assertBound(l,'step '+i);}
  const end=assertBound(l,'end');assert.ok(end.partitions===2&&end.bytes>0,'both lines took slots');
  index.close();memo.close();events.close();l.close();
});
