// MEM-01 3B commit 5a (3B-R04; PSEUDOCODE-06 B2; TESTS-06 B5, B6, B8, B9; RULINGS-07 S3-10, S3-12, Blind-9): the counter
// table in front of the logical index's namespace counts (CounterTier), against the file-backed head class (LogicalCounts,
// the class every option-off ledger keeps) as the script twin. Builder (Claude), 20 Nov 2026.
// Budgets: "default" is the product table (4,096 names, 262,144 units); "one" a one-entry table (every miss evicts);
// "zero" no table (rows 0: every name goes to the index, as the twin). The lower page/packet caches of TESTS-06 B8/B9 do
// not exist at this commit (they come with the resident tier), so every row here runs at a zero lower budget.
// Rows:
//  B5 SCRIPT     set A, set B, get A, settle; delete/re-add A; a cached absence then insert; a value changed between
//                iterator yields; evictions and an index compaction; names of 4,096 and 4,097 units; many long names; close.
//                Size, values, iteration and the index's own entries equal the twin at every step; text <= 524,288 bytes
//                and 0 after close.
//  NEG0          set(name,-0): get gives +0 (Object.is), as the twin, from the table and after a cold reload.
//  B6 IO         a direct (4,097-unit) set, and separately a direct delete, fail with IO: that error is kept and every
//                later size, get, set, delete, settle and an already open iterator's resume rethrow the same object.
//                Contrast: guarding only get and set (size answers from the index after the failure).
//  B6 RE-ENTRY   size called from inside a cold write refuses SOURCE_INDEX_MUTATION_DURING_READ; caught there, the write
//                completes and nothing is kept; let out of the write, it is kept and rethrown.
//  B8 PERSISTENT a changed packet, kept changed: a clean table hit answers until the CLOSE sweep refuses WF; a forced cold
//                miss (one-entry table, or no table) refuses SOURCE_INDEX_CHECKSUM at the read; a dirty value refuses
//                SOURCE_INDEX_CHECKSUM at its settle. Each fails the ledger, NOT_SEALED.
//  B9 TRANSIENT  a packet changed and restored before any reload or sweep: a clean authenticated entry and a newly
//                inserted one answer from the table and the owner seals; without a table the read refuses
//                SOURCE_INDEX_CHECKSUM; an independent earlier failure (Error EARLIER) stays primary.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {LogicalCounts,CounterTier,COUNTER_UNITS} from '../src/counter-tier.ts';
import {tracked} from './support/tmp.mjs';
import {setLedgerSeamsForTests} from '#test-seams';
// MEM-01 3B commit 8 (resident tier): these rows pin the counter table over its cold index on disk (I/O faults, re-entry from a cold write, changed packets). A stage-3A owner's resident arena is set here below one page, so every row
// keeps the physical path (packet files, descriptor pages and their checks) as at the parent; the resident tier and its
// spill have their own rows (entity-runtime-3b-r08-resident*.test.mjs).
setLedgerSeamsForTests({...(process.env.IRONTRELLIS_TEST_LEDGER_DENSE_AUDIT==='1'?{denseAudit:true}:{}),residentRowBytes:1});

const temp=()=>{const d=fs.realpathSync(tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'counter-3b-r04-'))));fs.chmodSync(d,0o700);return d;};
const thrown=fn=>{try{fn();}catch(e){return e;}return undefined;};
const code=e=>e===undefined?undefined:[e.name,e.code,e.detail===undefined?e.message:{...e.detail}];
const WF=['RecordStoreError','READ_UNAVAILABLE',{reason:'WORK_FILE_MISMATCH'}];
const IO=['RecordStoreError','READ_UNAVAILABLE',{reason:'WORK_FILE_IO',token:'EIO'}];
const BUDGETS={default:undefined,one:{rows:1,units:COUNTER_UNITS},zero:{rows:0,units:COUNTER_UNITS}};
const eio=()=>Object.assign(new Error('injected'),{code:'EIO'});
/** Every write of every file the table's index holds now fails with EIO. */
const failWrites=tier=>{for(const f of tier.workFiles())f.hooks.fault=op=>{if(op==='write')throw eio();};};
const flip=(fd,at)=>{const b=Buffer.alloc(1);fs.readSync(fd,b,0,1,at);b[0]^=1;fs.writeSync(fd,b,0,1,at);};
/** A table whose packet file reports its descriptor and the offset of each packet write. */
function watched(ledger,limits){const t=new CounterTier(temp(),ledger,limits);const w={fd:undefined,writes:[]};t.backing.file.hooks.wrote=(fd,offset,n)=>{w.fd=fd;w.writes.push([offset,n]);};return {t,w};}

function snap(x,names){return {size:x.size,values:names.map(n=>x.get(n)),list:[...x]};}
function twins(budget){const tl=new OwnerMemoryLedger({stage3A:true}),hl=new OwnerMemoryLedger();return {tier:new CounterTier(temp(),tl,BUDGETS[budget]),head:new LogicalCounts(temp(),hl),tl,hl};}

for(const budget of Object.keys(BUDGETS))test('B5 SCRIPT ('+budget+'): the table equals the head class at every step, in insertion order, through evictions and a compaction',()=>{
  const {tier,head,tl,hl}=twins(budget);const names=['A','B','C','D'];
  const both=fn=>{const a=thrown(()=>fn(head)),b=thrown(()=>fn(tier));assert.deepEqual(code(b),code(a));};
  const same=label=>{const h=snap(head,names),t=snap(tier,names);assert.deepEqual(t,h,label);assert.deepEqual([...tier.backing],[...head.backing],label+': the index holds the same entries');};
  both(x=>x.set('A',1));both(x=>x.set('B',2));assert.equal(tier.get('A'),1);tier.settle();same('set A, set B, get A, settle');
  assert.deepEqual([...tier].map(([k])=>k),['A','B']);
  both(x=>x.delete('A'));both(x=>x.set('A',3));same('delete and re-add A');assert.deepEqual([...tier].map(([k])=>k),['B','A']);
  assert.equal(tier.get('C'),undefined);assert.equal(head.get('C'),undefined);both(x=>x.set('C',4));same('a cached absence, then insert');
  for(let i=0;i<5;i++)both(x=>x.set('B',10+i));same('repeated updates of a present name');
  // a value changed between two yields: an open iterator writes through
  const hi=head[Symbol.iterator](),ti=tier[Symbol.iterator]();assert.deepEqual(ti.next(),hi.next());
  both(x=>x.set('C',99));both(x=>x.set('B',98));both(x=>x.set('D',7));
  const rest=it=>{const out=[];for(let s=it.next();!s.done;s=it.next())out.push(s.value);return out;};
  assert.deepEqual(rest(ti),rest(hi),'iteration under mutation');same('after iteration under mutation');
  // a compaction: re-adds append rows until the index compacts
  for(let i=0;i<120;i++){both(x=>x.delete('D'));both(x=>x.set('D',i));both(x=>x.set('A',i+1));}
  same('after delete/re-add cycles');
  assert.ok(tier.backing.workFileMetrics().compactions>0&&head.backing.workFileMetrics().compactions>0,'both indexes compacted');
  // names of 4,096 and 4,097 units: the first may be held, the second always goes to the index
  const n4096='x'.repeat(4096),n4097='y'.repeat(4097);names.push(n4096,n4097);
  both(x=>x.set(n4096,1));both(x=>x.set(n4097,2));both(x=>x.set(n4096,3));both(x=>x.set(n4097,4));same('4,096 and 4,097 units');
  // many long names: the unit bound evicts (dirty values written at eviction)
  for(let i=0;i<80;i++){const n=String(i).padStart(4,'0')+'z'.repeat(3996);names.push(n);both(x=>x.set(n,i));both(x=>x.set(n,i+1));}
  const c=tier.census();assert.ok(c.textBytes<=2*COUNTER_UNITS&&c.units<=COUNTER_UNITS,'text within 524,288 bytes: '+JSON.stringify(c));
  if(budget==='default')assert.ok(c.evictions>0&&c.updates>0,'evictions and deferred updates happened');
  same('many long names');
  assert.equal(tl.classifiedAllocationSamples().textUtf16Bounds.tables,tier.census().textBytes,'the ledger sees the table text under tables');
  tier.close();head.close();
  assert.equal(tier.census().textBytes,0);assert.equal(tl.classifiedAllocationSamples().textUtf16Bounds.tables,0,'text zero after close');
  tl.close();hl.close();
});

test('NEG0: set(name,-0) gives +0 from the table and from the index, as the head class',()=>{
  for(const budget of Object.keys(BUDGETS)){
    const {tier,head,tl,hl}=twins(budget);
    tier.set('n',5);head.set('n',5);tier.set('n',-0);head.set('n',-0);tier.set('m',-0);head.set('m',-0);
    for(const k of ['n','m']){assert.ok(Object.is(tier.get(k),0),budget+' '+k+' table');assert.ok(Object.is(head.get(k),0));}
    tier.settle();assert.deepEqual([...tier.backing],[...head.backing]);
    // after eviction, the cold value
    for(let i=0;i<4100&&budget==='one';i++)tier.get('e'+i);
    assert.ok(Object.is(tier.get('n'),0),budget+' after reload');
    tier.close();head.close();tl.close();hl.close();
  }
});

for(const what of ['set','delete'])test('B6 IO ('+what+'): a failed direct '+what+' is kept; size, get, set, delete, settle and an open iterator\'s resume rethrow it',()=>{
  const l=new OwnerMemoryLedger({stage3A:true}),tier=new CounterTier(temp(),l),long='q'.repeat(4097);
  tier.set('A',1);tier.set('B',2);tier.set(long,3);
  const it=tier[Symbol.iterator]();assert.deepEqual(it.next().value,['A',1]);
  failWrites(tier);
  const first=thrown(()=>what==='set'?tier.set(long,4):tier.delete(long));
  assert.deepEqual(code(first),IO);assert.equal(tier.failure.value,first);
  for(const [name,fn] of [['size',()=>tier.size],['get',()=>tier.get('A')],['set',()=>tier.set('A',9)],['delete',()=>tier.delete('B')],['settle',()=>tier.settle()],['resume',()=>it.next()],['new iterator',()=>[...tier]]])
    assert.equal(thrown(fn),first,name+' rethrows the kept failure');
  tier.close();assert.equal(l.closeOutcome().disposition,'OPEN');l.close();assert.equal(l.closeOutcome().disposition,'INELIGIBLE');
});

test('B6 RE-ENTRY: size from inside a cold write refuses; caught there nothing is kept, let out it is kept',()=>{
  const l=new OwnerMemoryLedger({stage3A:true}),tier=new CounterTier(temp(),l);tier.set('A',1);
  let inner;tier.backing.file.hooks.fault=op=>{if(op==='write'&&inner===undefined)inner=thrown(()=>tier.size);};
  tier.set('B',2);
  assert.equal(inner?.message,'SOURCE_INDEX_MUTATION_DURING_READ');assert.equal(inner.detail?.position,undefined);
  assert.equal(tier.failure,undefined);assert.equal(tier.get('B'),2);assert.equal(tier.size,2);
  tier.backing.file.hooks.fault=undefined;
  // let out of the cold write (the index's set calls size before writing)
  const real=tier.backing.set.bind(tier.backing);tier.backing.set=(k,v)=>{void tier.size;return real(k,v);};
  const escaped=thrown(()=>tier.set('C',3));
  assert.equal(escaped?.message,'SOURCE_INDEX_MUTATION_DURING_READ');assert.equal(tier.failure.value,escaped);assert.equal(thrown(()=>tier.size),escaped);
  tier.close();l.close();
});

/** A sealing owner around one table: an eligible stage-3A ledger whose only work files are the table's. */
function sealed(limits){const l=new OwnerMemoryLedger({stage3A:true});const {t,w}=watched(l,limits);l.latchSealEligibility();return {l,t,w,claims:()=>t.workFiles()};}
function finish(o){const errors=[];for(const fn of [()=>o.l.sealPoint('CLOSE',o.claims),()=>o.t.close(),()=>o.l.close()]){const e=thrown(fn);if(e!==undefined)errors.push(e);}return {errors,disposition:o.l.closeOutcome().disposition,seal:o.l.sealOutcome().seal};}

test('B8 PERSISTENT: a changed packet kept changed: hit until the sweep (WF), forced cold miss and dirty settle refuse SOURCE_INDEX_CHECKSUM',()=>{
  // (a) a clean table hit answers; the CLOSE sweep refuses WF
  {const o=sealed();o.t.set('A',1);o.t.set('B',2);o.l.sealPoint('OPEN',o.claims);flip(o.w.fd,o.w.writes[0][0]+3);
   assert.equal(o.t.get('A'),1,'the hit needs no read');const r=finish(o);assert.deepEqual(code(r.errors[0]),WF);assert.equal(r.seal,'NOT_SEALED');assert.equal(r.disposition,'FAILED');}
  // (b) forced cold miss: the one-entry table evicts A; no table reads A every time
  for(const limits of [BUDGETS.one,BUDGETS.zero]){const o=sealed(limits);o.t.set('A',1);o.t.set('B',2);o.l.sealPoint('OPEN',o.claims);flip(o.w.fd,o.w.writes[0][0]+3);
   const e=thrown(()=>o.t.get('A'));assert.equal(e?.message,'SOURCE_INDEX_CHECKSUM','rows '+limits.rows);assert.equal(o.t.failure.value,e);
   const r=finish(o);assert.equal(r.seal,'NOT_SEALED');assert.equal(r.disposition,'FAILED');assert.equal(o.l.sealCensus().phases.CLOSE,0,'no sweep after the failure');}
  // (c) a dirty value refuses at its settle (its write reads the changed packet first)
  {const o=sealed();o.t.set('A',1);o.l.sealPoint('OPEN',o.claims);o.t.set('A',5);assert.equal(o.t.census().dirty,1);flip(o.w.fd,o.w.writes[0][0]+3);
   const e=thrown(()=>o.t.settle());assert.equal(e?.message,'SOURCE_INDEX_CHECKSUM');assert.equal(thrown(()=>o.t.get('A')),e);
   const r=finish(o);assert.equal(r.seal,'NOT_SEALED');}
});

test('B9 TRANSIENT: changed and restored before any reload or sweep: table entries answer and the owner seals; no table refuses; EARLIER stays primary',()=>{
  // a clean authenticated entry (one-entry table: A evicted, then reloaded by a checked read) and a newly inserted entry
  for(const [label,limits,prepare] of [['authenticated',BUDGETS.one,t=>{t.set('A',1);t.set('B',2);assert.equal(t.get('A'),1);}],['inserted',undefined,t=>{t.set('A',1);}]]){
    const o=sealed(limits);prepare(o.t);o.l.sealPoint('OPEN',o.claims);const reads=o.t.census().misses;
    flip(o.w.fd,o.w.writes[0][0]+3);assert.equal(o.t.get('A'),1,label);flip(o.w.fd,o.w.writes[0][0]+3);
    assert.equal(o.t.census().misses,reads,label+': answered by the table, no read');
    const r=finish(o);assert.deepEqual(r.errors,[],label);assert.equal(r.seal,'SEALED',label);}
  // control: no table, the read in the interval refuses
  {const o=sealed(BUDGETS.zero);o.t.set('A',1);o.l.sealPoint('OPEN',o.claims);flip(o.w.fd,o.w.writes[0][0]+3);
   assert.equal(thrown(()=>o.t.get('A'))?.message,'SOURCE_INDEX_CHECKSUM');flip(o.w.fd,o.w.writes[0][0]+3);assert.equal(finish(o).seal,'NOT_SEALED');}
  // an independent earlier failure stays primary
  for(const limits of [undefined,BUDGETS.zero]){const o=sealed(limits);o.t.set('A',1);o.l.sealPoint('OPEN',o.claims);flip(o.w.fd,o.w.writes[0][0]+3);
   const earlier=new Error('EARLIER');o.t.backing.get=()=>{throw earlier;};
   assert.equal(thrown(()=>o.t.get('Z')),earlier);flip(o.w.fd,o.w.writes[0][0]+3);
   assert.equal(thrown(()=>o.t.get('A')),earlier,'kept');const r=finish(o);assert.equal(r.seal,'NOT_SEALED');assert.equal(r.disposition,'FAILED');}
});
