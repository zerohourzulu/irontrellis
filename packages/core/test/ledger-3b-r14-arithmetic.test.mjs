// MEM-01 3B commit 6 (3B-IMPL-NOTE-01 row 3B-R14; RULINGS-08 3(a); ANEW-DESIGN-03 "Incremental ledger arithmetic"):
// the scope totals. A sample no longer walks the active scratch scopes: reference counts per store and line, the class of
// each store, the scratch-only bytes and the text units move at scope entry and exit; the exact walk (today's body)
// answers instead while a scope is excluded (a line outside the six, a view whose store is not fixed), when the owned set
// is not the one the split was built on, when a shown store's length moved, or after an inconsistency; nested samples keep
// the baseline body. Dense mode compares every sample the totals answer with the walk. Builder (Claude), 20 Nov 2026.
// The totals run on stage-3A ledgers only (Coordinator ruling, 20 Nov: +21.4 MiB, +7.2% peak RSS on the option-off session
// at 10MiB on gate1; D7): an option-off ledger walks the scopes as before, with the caller's list and no totals state.
// Rows:
//  WALK     stage-3A: 30 nested scopes, each list with a counting iterator; 200 samples in the innermost read no list
//           (each list was read once, at entry), and give what the baseline body gives. Option-off: every sample walks
//           every list, as before the totals.
//  FIXED    stage-3A: the list a scope shows is the one it was given at entry: a view pushed into the caller's list
//           afterwards is not shown (candidate and baseline body agree). Option-off: the caller's list, as before (shown).
//  HAND     stage-3A: sample values worked out by hand for one store shown twice in a scope, on two lines, and as a
//           slot view with its slab (each read from a sample the totals answered).
//  MODEL    seeded model of the totals (F1): random programs (nested scopes with aliased views across lines, odd lines, bare
//           records, slab slots, stable frames, counted/versioned/plain providers that own shown stores, reports that move
//           the owned set, resizes, detaches, text bounds, a provider that samples during a capture, throwing operations)
//           run on a candidate and on a reference ledger whose samples use the baseline body (steps.a off); every
//           observation equal; every fallback reason reached on stage-3A; on option-off every outermost sample walked and
//           the totals answered none. The seed is printed.
//  DENSE    stage-3A: the same programs under the dense audit: every sample the totals answered was compared with the walk.
//  OFF      option-off (plain and dense): inside active scopes the totals hold no store and no excluded scope, answer no
//           sample and count no fallback; the same scopes on a stage-3A ledger hold their stores (the probe sees state).
//  ROUTE    a held combined replay (budget history, default bodies and bodies on disk), option-off and stage-3A, in a fresh
//           process per build: the observation log equals the baseline body's; on stage-3A the totals answered most
//           samples, on option-off none.
// Contrast (scratch tree): an alias left stale in the totals (a scope exit that drops the store while another scope still
// shows it) turns MODEL and DENSE red.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import {spawnSync} from 'node:child_process';
import { spawnSyncBounded } from './support/bounded-child.mjs'; // MR-475 addendum: bounded, the hang named
import {fileURLToPath} from 'node:url';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {BackingVersion} from '../src/backing-version.ts';
import {dedicatedBuffer} from '../src/staging-buffer.ts';
import {recordHash} from '../src/hash.ts';
import {STORE_LINE_VERSIONS} from '../src/store.ts';
import {outcome} from './support/ledger-differential.mjs';
import {setLedgerSeamsForTests} from '#test-seams';
import {tracked} from './support/tmp.mjs';

const here=path.dirname(fileURLToPath(import.meta.url)),root=path.resolve(here,'../../..');
const LINES=['tables','bodiesInMemory','buffers','staging','commandTables','unclassified'];
const reference=(options)=>{setLedgerSeamsForTests({steps:{a:false}});try{return new OwnerMemoryLedger(options);}finally{setLedgerSeamsForTests(undefined);}};
const OPTIONS=[['option-off',{}],['stage-3A',{stage3A:true}]];
function rng(seed){let s=seed>>>0||1;return()=>{s^=s<<13;s>>>=0;s^=s>>>17;s^=s<<5;s>>>=0;return s/4294967296;};}

// ---------- WALK ----------
class CountingList extends Array{static get [Symbol.species](){return Array;}
  [Symbol.iterator](){CountingList.reads++;return Array.prototype[Symbol.iterator].call(this);}}
CountingList.reads=0;
for(const [label,options] of OPTIONS)test('WALK ('+label+'): samples inside 30 nested scopes '+(options.stage3A?'read no scope list':'walk every scope list, as before the totals')+', and equal the baseline body',()=>{
  const run=(l)=>{const lists=[];const out=[];
    const nest=(d)=>{if(d===30){const before=CountingList.reads;for(let i=0;i<200;i++)out.push(l.sample());out.push({listReadsDuringSamples:CountingList.reads-before});return;}
      const list=new CountingList();list.push(dedicatedBuffer(8+d));if(d%3===0)list.push(lists.length?lists[0][0]:dedicatedBuffer(4));lists.push(list);
      l.withScratch('s'.repeat(d),list,()=>nest(d+1),LINES[d%6]);};
    CountingList.reads=0;nest(0);return {out,lists:lists.length,reads:CountingList.reads};};
  const c=run(new OwnerMemoryLedger(options)),cen=c.out.length;
  const lastReads=c.out[cen-1].listReadsDuringSamples;
  if(options.stage3A){assert.equal(lastReads,0,'the 200 samples read the scope lists '+lastReads+' times');
    assert.equal(c.reads,c.lists,'each list is read once, at its scope entry');}
  else assert.ok(lastReads>=200*30,'option-off: every sample walks every scope list, as before the totals (read '+lastReads+' times)');
  const r=run(reference(options));
  assert.deepEqual(c.out.slice(0,-1),r.out.slice(0,-1),'the totals give what the baseline body gives');
});

// ---------- FIXED ----------
for(const [label,options] of OPTIONS)test('FIXED ('+label+'): '+(options.stage3A?'a scope shows the list it was given at entry':"a scope shows the caller's list, as before the totals"),()=>{
  const run=(l)=>{const list=[dedicatedBuffer(16)],late=dedicatedBuffer(1000);return l.withScratch('',list,()=>{const a=l.sample();list.push(late);const b=l.sample();return [a.activeScratchBackingBytes,b.activeScratchBackingBytes];},'buffers');};
  const want=options.stage3A?[16,16]:[16,1016];
  assert.deepEqual(run(new OwnerMemoryLedger(options)),want);
  assert.deepEqual(run(reference(options)),want);
});

// ---------- HAND ----------
// Stage-3A sample values worked out by hand for aliased views, independent of both ledgers' scope lists (the MODEL reference
// is the same class and reads the same copied list). A fresh ledger owns nothing; A is a 100-byte store, B 40 bytes; text
// counts two bytes per UTF-16 unit; a store shown on one line is classed on that line, on two or more lines unclassified;
// an owned store is classed by its provider (the slab pool registers on 'buffers') and counted once.
//  1  scope 'ab' on buffers shows A and a subarray of A: one store: scratch 100, combined 100, text 4, buffers 100.
//  2  nested scope 'xyz' on tables shows another subarray of A and B: A is on two lines: unclassified 100, tables 40;
//     scratch 140, text 10 (tables 6, buffers 4).
//  3  a 16-byte slot on staging (withScratchSlots): its slab S (16,384 bytes, the pool's slab) becomes owned: owned |S|,
//     scratch 140+|S|, combined 140+|S|, buffers |S| (the provider's line, not staging).
//  4  nested scope on buffers shows the slot view and a whole view of its slab: one store, nothing changes.
// Each value is read from a sample the totals answered (the arithmetic census moves by one for it).
test('HAND (stage-3A): one store shown twice in a scope, on two lines, and as a slot view with its slab: the samples equal values worked out by hand',()=>{
  const l=new OwnerMemoryLedger({stage3A:true}),A=dedicatedBuffer(100),B=dedicatedBuffer(40);
  assert.deepEqual([A.buffer.byteLength,B.buffer.byteLength],[100,40]);
  const zero={tables:0,bodiesInMemory:0,buffers:0,staging:0,commandTables:0,unclassified:0};
  const seen=[];
  const at=(label,want)=>{l.sample();const before=l.sampleArithmeticCensus().totals,s=l.sample(),answered=l.sampleArithmeticCensus().totals-before,c=l.classifiedAllocationSamples();
    seen.push(label);assert.deepEqual({owned:s.trackedOwnedBackingBytes,scratch:s.activeScratchBackingBytes,combined:s.ownedAndScratchBackingBytes,text:s.activeTextUtf16UpperBoundBytes,classes:c.current,textByLine:c.textUtf16Bounds,answeredByTotals:answered},{...want,answeredByTotals:1},label);};
  at('0 no scope',{owned:0,scratch:0,combined:0,text:0,classes:zero,textByLine:zero});
  let slab=0;
  l.withScratch('ab',[A,A.subarray(10,20)],()=>{
    at('1 twice in one scope',{owned:0,scratch:100,combined:100,text:4,classes:{...zero,buffers:100},textByLine:{...zero,buffers:4}});
    l.withScratch('xyz',[A.subarray(50,60),B],()=>{
      at('2 on two lines',{owned:0,scratch:140,combined:140,text:10,classes:{...zero,tables:40,unclassified:100},textByLine:{...zero,tables:6,buffers:4}});
      l.withScratchSlots('',[16],'staging',([v])=>{
        slab=v.buffer.byteLength;assert.equal(v.byteLength,16);assert.equal(slab,16384,'the pool slab');
        const three={owned:slab,scratch:140+slab,combined:140+slab,text:10,classes:{...zero,tables:40,buffers:slab,unclassified:100},textByLine:{...zero,tables:6,buffers:4}};
        at('3 slot view',three);
        l.withScratch('',[v,new Uint8Array(v.buffer)],()=>{at('4 slot view and its slab',three);},'buffers');
      });
    },'tables');
  },'buffers');
  assert.deepEqual(seen.length,5);l.close();
});

// ---------- MODEL ----------
function program(l,seed,steps,stage3A){
  const r=rng(seed),log=[],lists=[];
  const stores=[];for(let i=0;i<10;i++){const n=1+Math.floor(r()*96),kind=Math.floor(r()*3);
    stores.push(stage3A?dedicatedBuffer(n):kind===0?new Uint8Array(n):kind===1?new Uint8Array(new ArrayBuffer(n,{maxByteLength:n*4})):Buffer.alloc(n));}
  const pick=()=>stores[Math.floor(r()*stores.length)];
  const viewOf=()=>{const base=pick(),k=Math.floor(r()*4);try{if(k===0||base.byteLength<2)return base;if(k===1)return base.subarray(0,base.byteLength>>1);if(k===2)return new DataView(base.buffer,base.byteOffset,base.byteLength);return base.subarray(1);}catch{return base;}};
  const counted={bufs:[],v:new BackingVersion()},versioned={bufs:[],raw:0},plain={bufs:[]},text={v:0},sampler={armed:false};
  for(let i=0;i<3;i++){counted.bufs.push(pick());versioned.bufs.push(pick());}
  const L=()=>LINES[Math.floor(r()*6)];
  log.push(['register',outcome(()=>{l.registerCounted('counted',()=>counted.bufs,()=>counted.v.value,L());l.registerVersioned('versioned',()=>versioned.bufs,()=>versioned.raw,L());
    if(!stage3A||r()<0.3)l.register('plain',()=>plain.bufs,L());l.registerTextBound('text',()=>text.v,L());
    l.register('sampler',function*(){if(sampler.armed)l.sample();},L());})]);
  let left=steps;
  const run=(depth)=>{
    while(left-->0){
      const op=Math.floor(r()*15);
      switch(op){
        case 0:case 1:case 2:{const k=Math.floor(r()*4),views=[];for(let j=0;j<k;j++)views.push(r()<0.05?{buffer:pick().buffer}:viewOf());
          const line=r()<0.04?'oddLine':L(),t='t'.repeat(Math.floor(r()*12)),thr=r()<0.08;lists.push(views);
          log.push(['scope',depth,outcome(()=>l.withScratch(t,views,()=>{run(depth+1);if(thr)throw new Error('op');return 1;},line))]);lists.pop();break;}
        case 3:if(depth>0)return;break;
        case 4:case 5:break;
        case 6:{if(r()<0.5){if(r()<0.6||counted.bufs.length===0)counted.bufs.push(pick());else counted.bufs.splice(Math.floor(r()*counted.bufs.length),1);counted.v.bump();}
          else{if(r()<0.5)versioned.bufs.push(pick());else versioned.bufs.pop();versioned.raw++;}
          if(r()<0.3){if(plain.bufs.length&&r()<0.5)plain.bufs.pop();else plain.bufs.push(pick());}break;}
        case 7:log.push(['frame',depth,outcome(()=>l.withStableBacking(()=>{run(depth+1);return 2;}))]);break;
        case 8:log.push(['backing',outcome(()=>l.classifiedBacking())]);break;
        case 9:{const s=pick();try{if(r()<0.25){if(!s.buffer.detached)s.buffer.transfer();}else if(s.buffer.resizable)s.buffer.resize(Math.floor(r()*s.buffer.maxByteLength));}catch{}break;}
        case 10:text.v=Math.floor(r()*500);break;
        case 11:sampler.armed=r()<0.3;break;
        case 12:{const sizes=[];for(let j=Math.floor(r()*3);j>=0;j--)sizes.push(r()<0.5?Math.floor(r()*3000):'x'.repeat(Math.floor(r()*40)));const line=r()<0.5?'buffers':'staging',t='u'.repeat(Math.floor(r()*6));
          log.push(['slots',depth,outcome(()=>l.withScratchSlots(t,sizes,line,()=>{run(depth+1);return 3;}))]);break;}
        case 13:if(lists.length){lists[lists.length-1].push(viewOf());}break;
        case 14:if(depth===0)log.push(['report',outcome(()=>{const s=l.classifiedAllocationSamples();return [s.current,s.peaks,s.textUtf16Bounds,s.bufferAndTextBounds,s.samples];})]);break;
      }
      log.push(['sample',depth,outcome(()=>l.sample())]);
    }
  };
  run(0);
  log.push(['close',outcome(()=>l.close())],['snapshot',outcome(()=>l.snapshot())]);
  return log;
}
const SEED=(()=>{const env=process.env.IRONTRELLIS_TEST_R14_SEED;return env!==undefined&&/^\d+$/.test(env)?Number(env)>>>0:crypto.randomBytes(4).readUInt32BE(0);})();
console.log('R14 model seed base='+SEED+' (repeat with IRONTRELLIS_TEST_R14_SEED='+SEED+')');
const SEEDS=48,STEPS=300;
function models(options,dense){
  const sum={totals:0,walked:0,excluded:0,basis:0,lengths:0,rebuilt:0,unsafe:0,denseCompared:0,baseline:0};let referenceTotals=0;
  if(dense)setLedgerSeamsForTests({denseAudit:true});
  try{for(let i=0;i<SEEDS;i++){const seed=(SEED+i*2654435761)>>>0;
    const c=new OwnerMemoryLedger(options),cl=program(c,seed,STEPS,options.stage3A===true);
    let ref;setLedgerSeamsForTests({...(dense?{denseAudit:true}:{}),steps:{a:false}});try{ref=new OwnerMemoryLedger(options);}finally{setLedgerSeamsForTests(dense?{denseAudit:true}:undefined);}
    const rl=program(ref,seed,STEPS,options.stage3A===true);
    if(JSON.stringify(cl)!==JSON.stringify(rl)){let at=0;while(at<cl.length&&JSON.stringify(cl[at])===JSON.stringify(rl[at]))at++;
      assert.fail('seed '+seed+' (base '+SEED+'): observation '+at+' of '+cl.length+' differs: candidate '+JSON.stringify(cl[at])+' baseline body '+JSON.stringify(rl[at]));}
    const k=c.sampleArithmeticCensus();for(const key of Object.keys(sum))sum[key]+=k[key];referenceTotals+=ref.sampleArithmeticCensus().totals;
    assert.equal(k.stores,0,'seed '+seed+': no store left in the totals after every scope ended');assert.equal(k.excludedScopes,0);}}
  finally{setLedgerSeamsForTests(undefined);}
  return {sum,referenceTotals};
}
for(const [label,options] of OPTIONS)test('MODEL ('+label+'): seeded programs, totals against the baseline body after every operation',(t)=>{
  t.diagnostic('seed base '+SEED);
  const {sum,referenceTotals}=models(options,false);
  t.diagnostic(JSON.stringify(sum));
  assert.equal(referenceTotals,0,'the reference never uses the totals');
  if(options.stage3A){assert.ok(sum.totals>=1000,'the totals answered samples: '+JSON.stringify(sum));
    for(const reason of ['excluded','basis','lengths','baseline'])assert.ok(sum[reason]>0,'fallback '+reason+' never reached: '+JSON.stringify(sum));}
  else{assert.equal(sum.totals,0,'option-off: the totals answered no sample: '+JSON.stringify(sum));assert.ok(sum.walked>=1000&&sum.baseline>0,JSON.stringify(sum));
    for(const reason of ['excluded','basis','lengths','unsafe','rebuilt'])assert.equal(sum[reason],0,'option-off: no totals fallback ('+reason+'): '+JSON.stringify(sum));}
  assert.equal(sum.denseCompared,0);
});

// ---------- DENSE ----------
for(const [label,options] of OPTIONS.filter(([,o])=>o.stage3A))test('DENSE ('+label+'): under the dense audit every sample the totals answer is compared with the walk',(t)=>{
  t.diagnostic('seed base '+SEED);
  const {sum}=models(options,true);
  t.diagnostic(JSON.stringify(sum));
  assert.ok(sum.totals>0);assert.equal(sum.denseCompared,sum.totals,'every totals sample compared');
});

// ---------- OFF ----------
function inScopes(l){const a=dedicatedBuffer(32),b=dedicatedBuffer(48),c=dedicatedBuffer(64);let seen;
  l.withScratch('a',[a,b],()=>l.withScratch('b',[b.subarray(8),c],()=>l.withScratch('c',[new DataView(c.buffer),a],()=>{for(let i=0;i<20;i++)l.sample();seen=l.sampleArithmeticCensus();},'buffers'),'buffers'),'buffers');
  return {inside:seen,after:l.sampleArithmeticCensus()};}
for(const dense of [false,true])test('OFF (option-off'+(dense?', dense':'')+'): the scope totals hold no store and answer no sample; every sample walks',()=>{
  if(dense)setLedgerSeamsForTests({denseAudit:true});
  try{const off=inScopes(new OwnerMemoryLedger({}));
    assert.equal(off.inside.stores,0,'option-off: the totals hold '+off.inside.stores+' stores while 3 scopes are active');
    assert.equal(off.inside.excludedScopes,0);
    for(const key of ['totals','excluded','basis','lengths','unsafe','rebuilt','denseCompared'])assert.equal(off.after[key],0,'option-off: '+key+' '+JSON.stringify(off.after));
    assert.ok(off.after.walked>=20,'option-off: every outermost sample walks: '+JSON.stringify(off.after));
    const on=inScopes(new OwnerMemoryLedger({stage3A:true}));
    assert.equal(on.inside.stores,3,'stage-3A: the same scopes hold their 3 stores (the probe sees totals state)');assert.equal(on.after.stores,0);
    assert.ok(on.after.totals>0);}
  finally{setLedgerSeamsForTests(undefined);}
  const {sum}=models({},dense);
  assert.equal(sum.totals,0,JSON.stringify(sum));assert.equal(sum.denseCompared,0,JSON.stringify(sum));assert.ok(sum.walked>0,JSON.stringify(sum));
});

// ---------- ROUTE ----------
function history(){
  const events=JSON.parse(fs.readFileSync(path.join(root,'conformance/v2-regenerated/histories/budget-set-v2.json'),'utf8'));
  let previousHash=null;const file=path.join(tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-r14-'))),'budget.jsonl');
  fs.writeFileSync(file,events.map((event,position)=>{const next=recordHash(previousHash,event,position);const row={version:STORE_LINE_VERSIONS['irontrellis-event/2'],previousHash,event,recordHash:next};previousHash=next;return JSON.stringify(row);}).join('\n')+'\n');
  return file;
}
const child=path.join(here,'support/ledger-r14-wholerun-child.mjs');
function wholeRun(body,option,budget){const h=history(),tmp=tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-r14-')));
  const r=spawnSyncBounded(process.execPath,[...process.execArgv.filter(a=>a.startsWith('--import')||a==='--experimental-strip-types'||a.startsWith('--conditions')),'--experimental-strip-types',child,body,option,budget,h,tmp],{encoding:'utf8',maxBuffer:1<<30,env:process.env}, 120_000);
  assert.equal(r.status,0,r.stderr);return JSON.parse(r.stdout);}
for(const option of ['off','on'])for(const [label,budget] of [['default bodies',''],['bodies on disk','0']])
  test('ROUTE (stage-3A '+option+', '+label+'): a held replay observes the same '+(option==='on'?'with the totals':'on the walk')+' as with the baseline body',(t)=>{
    const c=wholeRun('totals',option,budget),b=wholeRun('baseline',option,budget);t.diagnostic(JSON.stringify(c.census));
    assert.ok(JSON.stringify(c.log)===JSON.stringify(b.log),'observation logs differ');
    assert.equal(b.census.totals,0);
    if(option==='on')assert.ok(c.census.totals>0&&c.census.totals>=c.census.walked,'the totals answer most samples: '+JSON.stringify(c.census));
    else{assert.equal(c.census.totals,0,'option-off: the totals answer no sample: '+JSON.stringify(c.census));assert.ok(c.census.walked>0);assert.equal(c.census.basis+c.census.excluded+c.census.lengths+c.census.rebuilt+c.census.unsafe,0,JSON.stringify(c.census));}
  });
