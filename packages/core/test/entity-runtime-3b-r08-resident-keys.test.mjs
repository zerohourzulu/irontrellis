// MEM-01 3B commit 9 (3B-IMPL-NOTE-01 row 3B-R08 "Compares use resident full keys"; ANEW-DESIGN-03 "Every candidate equality
// uses the complete key"). A resident row's record holds its full keys in comparable form: a logical row [first-set
// sequence f64][bytes of the name's JSON text u32][the lookup key, JSON of [name, key]]; a source-intent row [key bytes
// u32][key UTF-8][value UTF-8] (text that is not well-formed keeps the physical path). The selector and order comparators,
// keys() and the source-intent lookups compare those bytes in place: no packet is decoded to compare, and keys() decodes a
// key only when it keeps it. Builder (Claude), 20 Nov 2026. Rows:
//  LOOKUP      default arena, 200 logical rows: has(), keys(), deletes, re-adds and inserts call the row decoder (read())
//              zero times; answers equal option-off.
//  SATURATED   sequences crossing 2^40 - 1 in one namespace (equal saturated prefixes): the order comparator compares the
//              resident full key (tag from the record's name bytes, full sequence); keys() equal option-off; no read().
//  COLLISION   four namespaces forced into one tag (fixed salt) on resident rows: keys(n) compares every row of the run by
//              its full name bytes and yields only n's; equal option-off; no read().
//  B11         seeded differential (seed printed; IRONTRELLIS_TEST_R08_KEYS_SEED) of the logical index at the default arena,
//              fixed and drawn salts, from sequence 0 and across saturation, against option-off; no read() in the run.
//  SOURCE      a stage-3A source-intent index at the default arena: get, has, overwrite and delete of resident rows decode
//              no packet (packet() is not called); a key or value with a lone surrogate keeps the physical path; every
//              answer equals the fcab393 class.
// Red on the parent (commit 8): its comparators and keys() decode each resident row (read(), packet()), and it holds
// text with lone surrogates in the arena.
// Contrast mutant (receipts): keys() comparing only the first 12 bytes of a resident row's name (a prefix taken for the
// name) makes COLLISION and B11 red.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {SourceIntentIndex} from '../src/source-intent-index.ts';
import {createOrdinaryReplayState} from '../src/state.ts';
import {FORMAT2} from '../src/s1/foundation.ts';
import {installEntityRuntime,entityRuntime} from '../src/entity-runtime.ts';
import {SourceIntentIndex as HeadSourceIntentIndex} from './support/fcab393/source-intent-index.ts';
import {setLedgerSeamsForTests} from '#test-seams';
import {tracked} from './support/tmp.mjs';
const WIN_SKIP_ORACLEWF = process.platform === "win32" && "the frozen work-file copy used as the oracle (test/support/fcab393, aa004ae) predates Windows work files and refuses there";

const temp=()=>{const d=fs.realpathSync(tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'resident-keys-'))));fs.chmodSync(d,0o700);return d;};
const DENSE=process.env.IRONTRELLIS_TEST_LEDGER_DENSE_AUDIT==='1';
const restoreSeams=()=>setLedgerSeamsForTests(DENSE?{denseAudit:true}:undefined);
const SALT=Buffer.from(Array.from({length:16},(_,i)=>0xa0+i));
const tagOf=(salt,name)=>createHash('sha256').update(salt).update(JSON.stringify(name)).digest().subarray(0,3);
/** Four names whose tags collide under SALT (as in entity-runtime-3b-r06-order-key). */
const COLLIDE=['ns:collide:68941','ns:collide:116814','ns:collide:226444','ns:collide:338959'];
const SATURATED=2**40-1;
const LONE_HIGH=String.fromCharCode(0xd800),LONE_LOW=String.fromCharCode(0xdc00);
function runtime(stage3A,{salt}={}){
  setLedgerSeamsForTests({...(DENSE?{denseAudit:true}:{}),...(salt?{orderKeySalt:()=>salt}:{})});
  try{const l=new OwnerMemoryLedger({stage3A}),state=createOrdinaryReplayState(FORMAT2);installEntityRuntime(state,{memoryLedger:l,tempParent:temp(),keepMemoryLedgerOpen:true});return {l,rt:entityRuntime(state),ix:entityRuntime(state).index};}
  finally{restoreSeams();}
}
const done=o=>{o.rt.close();o.l.close();};
const event=(ix,ops)=>{ix.begin();for(const [op,n,k] of ops)op==='set'?ix.set(n,k):ix.delete(n,k);ix.commit();};
/** Counts the calls of the row decoder (read()), the path every comparison took before this commit. */
function decodes(ix){const raw=ix.read.bind(ix),c={n:0};ix.read=row=>{c.n++;return raw(row);};return c;}
const answers=o=>{const out=[];for(let n=0;n<22;n++)out.push([...o.ix.keys('ns:'+n)],o.ix.has('ns:'+n,'k4'),o.ix.has('ns:'+n,'absent'),o.ix.size('ns:'+n));return out;};

test('LOOKUP: has(), keys(), deletes, re-adds and inserts of resident logical rows decode no row; answers equal option-off',()=>{
  const on=runtime(true),off=runtime(false);
  for(const o of [on,off])for(let r=0;r<10;r++)event(o.ix,Array.from({length:20},(_,n)=>['set','ns:'+n,'k'+r]));
  const c=decodes(on.ix),a=answers(on);
  assert.deepEqual(a,answers(off),'equal option-off');
  for(const o of [on,off])event(o.ix,[['delete','ns:2','k1'],['delete','ns:9','k9'],['set','ns:2','k1'],['set','ns:21','k0'],['delete','ns:4','k4']]);
  const b=answers(on);
  assert.deepEqual(b,answers(off),'equal option-off after deletes, re-adds and inserts');
  assert.equal(on.ix.residentCensus().rows,on.ix.lookup.size,'all rows resident');
  assert.equal(c.n,0,'no row decoded to compare or enumerate');
  done(on);done(off);
});

test('SATURATED: equal saturated prefixes are ordered by the resident full key (tag from the record, full sequence); keys() equal option-off; no row decoded',()=>{
  const on=runtime(true,{salt:SALT}),off=runtime(false);
  for(const o of [on,off]){o.ix.sequence=SATURATED-3;for(let r=0;r<8;r++)event(o.ix,[['set','ns:sat','k'+r],['set','ns:other','k'+r]]);}
  const c=decodes(on.ix);
  for(const o of [on,off])event(o.ix,[['delete','ns:sat','k5'],['set','ns:sat','k5'],['set','ns:sat','k9']]);
  const got=[...on.ix.keys('ns:sat')];
  assert.deepEqual(got,[...off.ix.keys('ns:sat')]);assert.deepEqual(got,['k0','k1','k2','k3','k4','k6','k7','k5','k9']);
  assert.equal(c.n,0,'saturated comparisons and the enumeration decode no row');
  done(on);done(off);
});

test('COLLISION: on resident rows keys(n) compares every row of a shared tag run by its full name bytes and yields only its own; no row decoded',()=>{
  assert.equal(new Set(COLLIDE.map(n=>tagOf(SALT,n).toString('hex'))).size,1,'precondition: one tag');
  const on=runtime(true,{salt:SALT}),off=runtime(false);
  for(const o of [on,off])for(let r=0;r<5;r++)event(o.ix,[...COLLIDE.map(n=>['set',n,'m'+r]),['set','other','m'+r]]);
  const c=decodes(on.ix);
  for(const n of COLLIDE)assert.deepEqual([...on.ix.keys(n)],[...off.ix.keys(n)],n);
  for(const n of COLLIDE)assert.deepEqual([...on.ix.keys(n)],['m0','m1','m2','m3','m4'],n);
  assert.equal(c.n,0,'no row decoded');assert.equal(on.ix.residentCensus().rows,25);
  done(on);done(off);
});

const rng=seed=>()=>{seed|=0;seed=seed+0x6D2B79F5|0;let t=Math.imul(seed^seed>>>15,1|seed);t=t+Math.imul(t^t>>>7,61|t)^t;return ((t^t>>>14)>>>0)/4294967296;};
const POOL=['a','b','','\u{1F600}','\u{10437}x','ascii-key','x'.repeat(23)+'A','x'.repeat(23)+'B','x'.repeat(24)+'1','x'.repeat(24)+'2',...COLLIDE];
test('B11: seeded differential of resident rows against option-off, fixed and drawn salts, from 0 and across saturation; no row decoded',ctx=>{
  const seed=Number(process.env.IRONTRELLIS_TEST_R08_KEYS_SEED??Math.floor(Math.random()*2**31));ctx.diagnostic('R08 keys model seed '+seed);
  for(const [start,events] of [[0,150],[SATURATED-40,120]]){
    const random=rng(seed+start%1000),pick=a=>a[Math.floor(random()*a.length)];
    const runs=[runtime(true,{salt:SALT}),runtime(true),runtime(false)];for(const o of runs)o.ix.sequence=start;
    const counters=runs.slice(0,2).map(o=>decodes(o.ix));
    for(let e=0;e<events;e++){
      const ops=[];for(let i=1+Math.floor(random()*4);i>0;i--)ops.push([random()<0.7?'set':'delete',pick(POOL),'k'+Math.floor(random()*6)]);
      const enumerate=random()<0.25?pick(POOL):undefined,discard=random()<0.15;
      const outs=runs.map(o=>{const ix=o.ix;ix.begin();for(const [op,n,k] of ops)op==='set'?ix.set(n,k):ix.delete(n,k);
        let seen;if(enumerate!==undefined){seen=[];for(const k of ix.keys(enumerate)){seen.push(k);if(seen.length===1){ix.delete(enumerate,k);ix.set(enumerate,k);}}}
        if(discard)ix.discard();else ix.commit();return {seen,lists:POOL.map(n=>[[...ix.keys(n)],ix.size(n)])};});
      assert.deepEqual(outs[0],outs[2],'fixed salt, seed '+seed+' start '+start+' event '+e);assert.deepEqual(outs[1],outs[2],'drawn salt, seed '+seed+' start '+start+' event '+e);
    }
    assert.deepEqual(counters.map(c=>c.n),[0,0],'no row decoded (start '+start+')');
    assert.ok(runs[0].ix.residentCensus().rows>0);
    for(const o of runs)done(o);
  }
});

test('SOURCE: resident source-intent rows are found and compared by their key bytes (no packet decoded); text with a lone surrogate keeps the physical path; answers equal the fcab393 class',{ skip: WIN_SKIP_ORACLEWF }, ()=>{
  const noop=()=>{},l=new OwnerMemoryLedger({stage3A:true}),hl=new OwnerMemoryLedger();
  const x=new SourceIntentIndex(temp(),l,noop,noop,()=>l.refuse()),h=new HeadSourceIntentIndex(temp(),hl,noop,noop,()=>hl.refuse());
  const keys=Array.from({length:50},(_,i)=>'key:'+i).concat(['','\u{1F600}','\u{E9}t\u{E9}']);
  for(const m of [x,h])for(const k of keys)m.set(k,'v:'+k);
  const raw=x.packet.bind(x),c={n:0};x.packet=row=>{c.n++;return raw(row);};
  const ask=m=>keys.flatMap(k=>[m.get(k),m.has(k),m.has(k+'?')]);
  assert.deepEqual(ask(x),ask(h),'equal the head class');
  for(const m of [x,h]){m.set('key:3','changed');m.set('key:4','w'.repeat(300));m.delete('key:5');m.set('new','n');}
  assert.deepEqual(ask(x),ask(h),'equal the head class after overwrites, a delete and an insert');
  assert.equal(c.n,0,'no packet decoded for lookups, overwrites and deletes of resident rows');
  for(const m of [x,h]){m.set('lone'+LONE_HIGH,'v');m.set('v-lone','w'+LONE_LOW+'x');}
  const pick=m=>[...m.entries()].filter(([k])=>k==='lone'+LONE_HIGH||k==='v-lone');
  assert.deepEqual(pick(x),pick(h),'lone surrogates round-trip');
  const rowOf=k=>x.lookup.find(Buffer.from(k),x.compare);
  assert.deepEqual([x.isResident(rowOf('lone'+LONE_HIGH)),x.isResident(rowOf('v-lone')),x.isResident(rowOf('key:1'))],[false,false,true],'text that is not well-formed keeps the physical path');
  assert.deepEqual([...x.entries()],[...h.entries()],'entries equal');
  x.close();h.close();l.close();hl.close();
});
