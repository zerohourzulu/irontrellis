// MEM-01 3B commit 8 (3B-IMPL-NOTE-01 row 3B-R08, section 2 "P chunks"; RULINGS-08 3(c); RULINGS-09 Q5; Fable F1; Coordinator
// c7 Q7). On a stage-3A owner the logical index's committed rows and every source-intent index's rows are held in memory
// (resident-rows.ts): records in 4 KiB pages of each index's own page chunks, inside one bounded arena per owner (32 MiB since MEM-01 3C C5, 16 MiB before;
// LEDGER.residentRowBytes, a test seam, sets it). A row the arena cannot take, or larger than a page, keeps the physical
// path (packet file, descriptor pages, checked reads). An arena of zero bytes gives no resident tier: the physical path and,
// for the logical order, the head comparator (no salt). Builder (Claude), 20 Nov 2026. Rows:
//  F1 SOURCE-INTENT  seeded model test (seed printed; IRONTRELLIS_TEST_R08_SEED repeats it) of set, get, has, delete, clear,
//                    entries and entries under mutation (row reuse by overwrite, rows moving between tiers, compaction) on a
//                    stage-3A SourceIntentIndex at the default arena, a three-page arena and a zero arena, against the
//                    fcab393 class (test/support/fcab393) on a ledger without the option: every answer, size and order equal
//                    after every operation; the tiers used are pinned.
//  F1 LOGICAL        the same for the logical index of a stage-3A runtime (sets, deletes, re-adds, discards, enumerations
//                    under mutation, explicit compactions, row reuse from the free list, oversized rows) against the
//                    fcab393 LogicalIndex: keys(), size() and has() equal after every event.
//  RESIDENT          default arena: 200 rows in 20 namespaces: nothing is written to the key file or the descriptor pages,
//                    enumerations, lookups, deletes and re-adds read no packet; option-off reads packets as before.
//  ZERO              residentRowBytes 0: a stage-3A logical index draws no salt and orders by (JSON name, sequence) like
//                    option-off (the head comparator), reading packets; no resident tier.
//  FALLBACK          a two-page arena: rows beyond it, and a row larger than a page at the default arena, go to the
//                    physical path, whose checked read still refuses a changed packet (LOGICAL_INDEX_CHECKSUM); the
//                    resident rows answer.
//  ARENA             one arena per owner: two indexes share it and never hold more pages than it has; a closed index
//                    gives its pages back; the owner's providers show the pages; a runtime that closes returns all of them;
//                    the owner seals with the resident rows (nothing written for them).
// Commit 10 (spill): a full arena first spills the index's own oldest record pages; the three-page models spill; ARENA counts
// extent-table pages; FALLBACK's two-page arena reaches the physical path once its directory and extent-table pages hold it.
// Red on 1f55ba1c (the parent): no resident tier (residentCensus is not a function; packets written and read; a salt drawn
// at a zero arena).
// Contrast mutant (receipts): a removed record that leaves its directory entry (a stale address after row reuse) makes the
// F1 rows red.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {SourceIntentIndex} from '../src/source-intent-index.ts';
import {createOrdinaryReplayState} from '../src/state.ts';
import {FORMAT2} from '../src/s1/foundation.ts';
import {installEntityRuntime,entityRuntime} from '../src/entity-runtime.ts';
import {SourceIntentIndex as HeadSourceIntentIndex} from './support/fcab393/source-intent-index.ts';
import {LogicalIndex as HeadLogicalIndex} from './support/fcab393/logical-index.ts';
import {setLedgerSeamsForTests} from '#test-seams';
import {tracked} from './support/tmp.mjs';
const WIN_SKIP_ORACLEWF = process.platform === "win32" && "the frozen work-file copy used as the oracle (test/support/fcab393, aa004ae) predates Windows work files and refuses there";

const temp=()=>{const d=fs.realpathSync(tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'resident-'))));fs.chmodSync(d,0o700);return d;};
const DENSE=process.env.IRONTRELLIS_TEST_LEDGER_DENSE_AUDIT==='1';
const restoreSeams=()=>setLedgerSeamsForTests(DENSE?{denseAudit:true}:undefined);
/** Builds with the arena seam set (it is read once per owner, when its first resident index is made). */
function withArena(bytes,build,more={}){setLedgerSeamsForTests({...(DENSE?{denseAudit:true}:{}),...(bytes===undefined?{}:{residentRowBytes:bytes}),...more});try{return build();}finally{restoreSeams();}}
const ARENAS=[['default',undefined],['three pages',3*4096],['zero',0]];
const noop=()=>{};
const sii=(l,t=temp())=>new SourceIntentIndex(t,l,noop,noop,()=>l.refuse());
const outcome=fn=>{try{return {value:fn()};}catch(e){return {error:e?.message??String(e)};}};
/** A small deterministic generator (mulberry32). */
const rng=seed=>()=>{seed|=0;seed=seed+0x6D2B79F5|0;let t=Math.imul(seed^seed>>>15,1|seed);t=t+Math.imul(t^t>>>7,61|t)^t;return ((t^t>>>14)>>>0)/4294967296;};
const SEED=Number(process.env.IRONTRELLIS_TEST_R08_SEED??Math.floor(Math.random()*2**31));
const KEYS=['','a','b','\u{1F600}','\u{10437}x','été','x'.repeat(23)+'A','x'.repeat(23)+'B','long:'+'k'.repeat(5000),...Array.from({length:60},(_,i)=>'key:'+i)];

test('F1 SOURCE-INTENT: seeded model of a stage-3A source-intent index (default, three-page and zero arenas) against the fcab393 class, every answer equal after every operation',{ skip: WIN_SKIP_ORACLEWF }, ctx=>{
  ctx.diagnostic('R08 model seed '+SEED);
  const tiers=[];
  for(const [label,bytes] of ARENAS){
    const random=rng(SEED+bytes%997||SEED),pick=a=>a[Math.floor(random()*a.length)];
    const value=()=>random()<0.03?'v'.repeat(4200+Math.floor(random()*100)):'v'+Math.floor(random()*1e6)+'.'.repeat(Math.floor(random()*240));
    const l=withArena(bytes,()=>new OwnerMemoryLedger({stage3A:true})),hl=new OwnerMemoryLedger();
    const [x]=withArena(bytes,()=>[sii(l)]),h=new HeadSourceIntentIndex(temp(),hl,noop,noop,()=>hl.refuse());
    let held=0,both=0;const step=(i,name,fn)=>{const a=outcome(()=>fn(x)),b=outcome(()=>fn(h));assert.deepEqual(a,b,label+' seed '+SEED+' op '+i+' '+name);const c=x.residentCensus();if(c!==undefined&&c.rows>0){held++;if(c.rows<x.size)both++;}};
    for(let i=0;i<2500;i++){
      const r=random(),k=pick(KEYS);
      if(r<0.42){const v=value();step(i,'set',m=>{m.set(k,v);return m.size;});}
      else if(r<0.6)step(i,'delete',m=>m.delete(k));
      else if(r<0.8)step(i,'get/has',m=>[m.get(k),m.has(k),m.size]);
      else if(r<0.9)step(i,'entries',m=>[...m.entries()]);
      else if(r<0.995){const k2=pick(KEYS),v=value();step(i,'entries under mutation',m=>{const out=[];let n=0;for(const e of m.entries()){out.push(e);if(++n===2){m.delete(k);m.set(k2,v);}}return out;});}
      else step(i,'clear',m=>{m.clear();return m.size;});
    }
    step(-1,'final entries',m=>[...m.entries()]);
    const census=x.residentCensus(),rows=[...x.entries()].length;
    tiers.push([label,census?.rows,rows,x.file.length>0,held,both]);
    // As F1 LOGICAL (commit 10, Q16): both tiers are pinned during the run at the default arena; at three pages the tier
    // state depends on the seed (the arena may hold no record page when the index is cleared or emptied near the end), so
    // only the answers are pinned there. MEM-01 3B: the earlier final-state pin failed for some seeds (receipts c14-repin).
    if(bytes===0)assert.equal(census,undefined,'zero arena: no resident tier');
    else if(bytes===undefined){assert.ok(held>0&&both>0,label+': rows held in memory beside physical ones (values larger than a page) during the run');assert.ok(census.arenaPages*4096<=16*1024*1024,label+': within the arena');}
    x.close();h.close();l.close();hl.close();
  }
  ctx.diagnostic('tiers [arena, resident rows, rows, packet file written, operations with rows held, operations with both tiers]: '+JSON.stringify(tiers));
});

function runtime(stage3A,bytes,more){return withArena(bytes,()=>{const l=new OwnerMemoryLedger({stage3A}),state=createOrdinaryReplayState(FORMAT2);installEntityRuntime(state,{memoryLedger:l,tempParent:temp(),keepMemoryLedgerOpen:true});return {l,rt:entityRuntime(state),ix:entityRuntime(state).index};},more);}
const done=o=>{o.rt.close();o.l.close();};
const NAMES=['a','b','','\u{1F600}','actor:shared-long-prefix:1','actor:shared-long-prefix:2','n'.repeat(4100),'nonce:x'];
const MEMBERS=['k0','k1','k2','k3','k4','k5','m'.repeat(4090)];
test('F1 LOGICAL: seeded model of the stage-3A logical index (default, three-page and zero arenas) against the fcab393 LogicalIndex: keys, size and has equal after every event',{ skip: WIN_SKIP_ORACLEWF }, ctx=>{
  ctx.diagnostic('R08 model seed '+SEED);
  const tiers=[];
  for(const [label,bytes] of ARENAS){
    const random=rng(SEED*7+(bytes??1)%1009),pick=a=>a[Math.floor(random()*a.length)];
    const o=runtime(true,bytes),hl=new OwnerMemoryLedger(),h=new HeadLogicalIndex(hl,temp()),both=[o.ix,h];let held=0,mixed=0;
    for(let e=0;e<400;e++){
      const ops=[];for(let i=1+Math.floor(random()*5);i>0;i--)ops.push([random()<0.65?'set':'delete',pick(NAMES),pick(MEMBERS)]);
      const enumerate=random()<0.25?pick(NAMES):undefined,discard=random()<0.12,compact=random()<0.05;
      const outs=both.map(ix=>outcome(()=>{ix.begin();for(const [op,n,k] of ops)op==='set'?ix.set(n,k):ix.delete(n,k);
        let seen;if(enumerate!==undefined){seen=[];for(const k of ix.keys(enumerate)){seen.push(k);if(seen.length===1){ix.delete(enumerate,k);ix.set(enumerate,k);}}}
        if(discard)ix.discard();else ix.commit();if(compact)ix.compact();
        return {seen,lists:NAMES.map(n=>[[...ix.keys(n)],ix.size(n),MEMBERS.map(k=>ix.has(n,k))])};}));
      assert.deepEqual(outs[0],outs[1],label+' seed '+SEED+' event '+e+': '+JSON.stringify(ops).slice(0,200));
      const c=o.ix.residentCensus();if(c!==undefined&&c.rows>0){held++;if(c.rows<o.ix.lookup.size)mixed++;}
    }
    const census=o.ix.residentCensus();tiers.push([label,census?.rows,o.ix.lookup.size,o.ix.file.length,held,mixed]);
    if(bytes===0)assert.equal(census,undefined,'zero arena: no resident tier');
    else if(bytes===undefined)assert.ok(held>0&&mixed>0,label+': rows held in memory beside physical ones (the names and members larger than a page) during the run');
    // (a three-page arena is shared with the runtime's other indexes, which may hold every page: only the answers are pinned.)
    done(o);h.close();hl.close();
  }
  ctx.diagnostic('tiers [arena, resident rows, committed rows, key file bytes, events with rows held, events with both tiers]: '+JSON.stringify(tiers));
});

/** Every packet read of a work file under the index, by counting the reads of its key file and the runtime's source indexes. */
const event=(ix,ops)=>{ix.begin();for(const [op,n,k] of ops)op==='set'?ix.set(n,k):ix.delete(n,k);ix.commit();};
test('RESIDENT: at the default arena nothing is written for the committed rows, and enumerations, lookups, deletes and re-adds read no packet; option-off reads as before',()=>{
  const on=runtime(true),off=runtime(false);
  for(const o of [on,off])for(let r=0;r<10;r++)event(o.ix,Array.from({length:20},(_,n)=>['set','ns:'+n,'k'+r]));
  const before=[on.ix.file.reads,on.ix.rows.file.reads],offBefore=off.ix.file.reads;
  for(const o of [on,off]){for(let n=0;n<20;n++){[...o.ix.keys('ns:'+n)];o.ix.has('ns:'+n,'k3');o.ix.size('ns:'+n);}event(o.ix,[['delete','ns:3','k1'],['delete','ns:7','k9'],['set','ns:3','k1']]);}
  assert.deepEqual({keyFile:on.ix.file.length,descriptorRows:on.ix.rows.length,keyFileReads:on.ix.file.reads-before[0],descriptorReads:on.ix.rows.file.reads-before[1]},{keyFile:0,descriptorRows:0,keyFileReads:0,descriptorReads:0},'stage-3A: no packet or descriptor written or read');
  assert.equal(on.ix.residentCensus().rows,199,'all 199 committed rows held (200, one deleted)');
  assert.ok(off.ix.file.reads-offBefore>100,'option-off: packets read as at head ('+(off.ix.file.reads-offBefore)+')');
  for(let n=0;n<20;n++)assert.deepEqual([...on.ix.keys('ns:'+n)],[...off.ix.keys('ns:'+n)]);
  // the runtime's source-intent indexes: the counts index holds its rows in memory too
  const counts=on.ix.counts.backing;assert.ok(counts.residentCensus().rows>0&&counts.file.length===0,'the counts index: resident, nothing written');
  done(on);done(off);
});

test('ZERO: with a zero arena a stage-3A logical index draws no salt and orders by (JSON name, sequence) like option-off, reading packets; no resident tier',()=>{
  const names=['beta','alpha','\u{1F600}','gamma',''],seen=[];
  const zero=runtime(true,0,{orderKeySalt:d=>{seen.push(d);return undefined;}}),off=runtime(false);
  for(const o of [zero,off])event(o.ix,names.map(n=>['set',n,'k']));
  const listed=ix=>[...ix.order.rows()].map(r=>ix.read(r));
  assert.deepEqual(seen.length,0,'no salt drawn');
  assert.deepEqual(listed(zero.ix),listed(off.ix),'the head order');
  assert.equal(zero.ix.residentCensus(),undefined,'no resident tier');
  assert.ok(zero.ix.file.length>0&&zero.ix.file.reads>0,'packets written and read');
  done(zero);done(off);
});

test('FALLBACK: rows a two-page arena cannot take, and a row larger than a page, keep the physical path and its checked read; the resident rows answer',()=>{
  const small=runtime(true,2*4096);
  for(let r=0;r<20;r++)event(small.ix,Array.from({length:15},(_,n)=>['set','ns:'+n,'member-'+r]));
  const c=small.ix.residentCensus(),total=small.ix.lookup.size;
  assert.ok(c.rows>0&&c.rows<total&&c.arenaPages===2,'both tiers ('+c.rows+' of '+total+'; pages '+c.arenaPages+')');
  assert.ok(small.ix.file.length>0,'physical packets written');
  const physical=[...small.ix.order.rows()].find(r=>!small.ix.isResident(r)),[name]=small.ix.read(physical),resident=[...small.ix.order.rows()].find(r=>small.ix.isResident(r)),[rname]=small.ix.read(resident);
  const d=small.ix.rows.get(physical),file=small.ix.file,read=file.read;
  file.read=function(offset,length){const b=Buffer.from(read.call(file,offset,length));if(offset===d.offset)b[1]^=0x20;return b;};
  let err;try{[...small.ix.keys(name)];}catch(e){err=e;}
  assert.equal(err?.message,'LOGICAL_INDEX_CHECKSUM','a changed physical packet is refused at its checked read');
  if(rname!==name)assert.equal([...small.ix.keys(rname)].length,20,'a namespace on resident rows answers');
  delete file.read;done(small);
  const big=runtime(true);event(big.ix,[['set','n'.repeat(5000),'k'],['set','small','k']]);
  assert.deepEqual({rows:big.ix.residentCensus().rows,committed:big.ix.lookup.size,written:big.ix.file.length>5000},{rows:1,committed:2,written:true},'a row larger than a page goes to the physical path');
  assert.deepEqual([...big.ix.keys('n'.repeat(5000))],['k']);done(big);
});

test('ARENA: one bounded arena per owner, shared by its indexes; closes give pages back; the owner\'s providers show them; the owner seals',()=>{
  const l=withArena(4*4096,()=>new OwnerMemoryLedger({stage3A:true})),[a,b]=withArena(4*4096,()=>[sii(l),sii(l)]);
  for(let i=0;i<400;i++){a.set('a'+i,'x'.repeat(40));b.set('b'+i,'y'.repeat(40));}
  const ca=a.residentCensus(),cb=b.residentCensus();
  const held=c=>c.pages+c.directoryPages+c.extentPages;
  assert.ok(ca.arenaPages<=4&&held(ca)+held(cb)===ca.arenaPages,'the two indexes hold the arena\'s pages between them (records, directory, extent table), never more than four: '+JSON.stringify([ca,cb]));
  for(let i=0;i<400;i++){assert.equal(a.get('a'+i),'x'.repeat(40));assert.equal(b.get('b'+i),'y'.repeat(40));}
  const shown=[...a.privateMemoryBuffers()].reduce((n,x)=>n+x.byteLength,0);
  assert.ok(shown>=ca.allocatedBytes&&ca.allocatedBytes>=(ca.pages+ca.directoryPages)*4096,'the provider shows the resident chunks');
  a.close();assert.equal(b.residentCensus().arenaPages,held(cb),'a closed index gives its pages back');
  b.close();l.close();
  const o=runtime(true);o.l.latchSealEligibility();o.l.sealPoint('OPEN',()=>o.rt.workFiles());
  for(let r=0;r<30;r++)event(o.ix,Array.from({length:10},(_,n)=>['set','ns:'+n,'k'+r]));
  assert.equal(o.ix.file.sealState().length,0,'nothing written for resident rows');
  o.l.sealPoint('CLOSE',()=>o.rt.workFiles());const census=o.ix.residentCensus();o.rt.close();o.l.close();
  assert.ok(census.rows===300,'held');assert.equal(o.l.sealOutcome().seal,'SEALED');
  assert.equal(o.ix.residentCensus().arenaPages,0,'the runtime\'s close returned every page');
});
