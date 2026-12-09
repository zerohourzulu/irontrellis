// MEM-01 Stage 3A, 3A commit 12 (plan commit 9: pending map without spill; Builder's coding agent, 18 Nov 2026).
// 3A note 01 R13, R15, R16 (DESIGN-06 3A para 3; PSEUDOCODE-06 A3; TESTS-06 A3; RULINGS-06 S3-01; RULINGS-07 Fable F1).
// On a stage-3A ledger one event's pending logical rows are an insertion-ordered map of frozen rows, limited to 4,096 rows
// and 524,288 UTF-16 units (cost = encoded key + stored name + key); equality with either limit fits. Replacement keeps its
// place, delete and re-add moves to the tail, delete subtracts the full cost, the commit visits deletes before inserts.
// Its text is charged under staging as twice the units; an empty map has no file and a nonspill event creates no file.
// 3A commit 13 (plan commit 10; R14; TESTS-06 A4, A5 3A part; Coordinator Q5): the first operation that would exceed either
// bound spills exactly once before insertion (it was refused in commit 12); later rows go straight to the spill until the
// next clear; a retirement closes the spill directly and once; spill faults keep the first error primary and mark the
// owner failed; SourceIntentIndex's guard keeps the original error primary when failed() throws (stage-3A ledgers).
// Ledgers without the option keep the file-backed head class (ruling D7).
// F1: a seeded randomized model test of the map against the unmodified head class (copied below as the oracle) after
// every operation. The seed is printed as a test diagnostic (TAP receipt); IRONTRELLIS_TEST_F1_SEED overrides it.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createRequire,syncBuiltinESMExports} from 'node:module';
import {CompositeBackingVersion} from '../src/backing-version.ts';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {SourceIntentIndex} from '../src/source-intent-index.ts';
import {PendingLogicalMap,PENDING_ROWS,PENDING_UNITS} from '../src/pending-logical-map.ts';
import {createOrdinaryReplayState} from '../src/state.ts';
import {FORMAT2} from '../src/s1/foundation.ts';
import {installEntityRuntime,entityRuntime} from '../src/entity-runtime.ts';
import {tracked} from './support/tmp.mjs';

const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-3a-pending-')));
const cost=(k,row)=>k.length+row.name.length+row.key.length;
const row=(name,key,sequence=0,present=true,wasPresent=false)=>({name,key,present,wasPresent,sequence});
const runtime=stage3A=>{const l=new OwnerMemoryLedger({stage3A}),state=createOrdinaryReplayState(FORMAT2);installEntityRuntime(state,{memoryLedger:l,tempParent:temp()});return {l,rt:entityRuntime(state)};};
/** A stage-3A ledger whose samples and refusals a test can observe or fail. */
class ProbeLedger extends OwnerMemoryLedger{onSample=undefined;refusing=false;refusals=0;
  sample(){this.onSample?.();return super.sample();}
  refuse(){this.refusals++;this.refusing=true;try{return super.refuse();}finally{this.refusing=false;}}}
const mapOn=()=>{const l=new ProbeLedger({stage3A:true});return {l,m:new PendingLogicalMap(temp(),l)};};
/** Every close attempt of every SourceIntentIndex, per instance; an armed fault is thrown once after the real close ran. */
const closes=new Map(),originalClose=SourceIntentIndex.prototype.close;let closeFault;
SourceIntentIndex.prototype.close=function(){closes.set(this,(closes.get(this)??0)+1);originalClose.call(this);if(closeFault!==undefined){const f=closeFault;closeFault=undefined;throw f;}};
test.after(()=>{SourceIntentIndex.prototype.close=originalClose;});
/** fs.writeSync with an armed EIO at the n-th packet write (a packet is JSON text, '["...'). */
const cjsFs=createRequire(import.meta.url)('node:fs'),originalWrite=cjsFs.writeSync;let packetFault;
cjsFs.writeSync=function(fd,buffer,...rest){if(packetFault!==undefined&&buffer?.[0]===0x5b&&buffer?.[1]===0x22&&--packetFault.n===0){const f=packetFault.error;packetFault=undefined;throw f;}return originalWrite.call(this,fd,buffer,...rest);};syncBuiltinESMExports();
test.after(()=>{cjsFs.writeSync=originalWrite;syncBuiltinESMExports();});
test.afterEach(()=>{assert.equal(packetFault,undefined,'an armed write fault was used');assert.equal(closeFault,undefined,'an armed close fault was used');packetFault=undefined;closeFault=undefined;});
const EIO=label=>Object.assign(new Error('EIO: injected '+label),{code:'EIO'});
const isIO=(e,cause)=>e?.code==='READ_UNAVAILABLE'&&e.detail?.reason==='WORK_FILE_IO'&&e.detail?.token==='EIO'&&e.cause===cause;
const noPosition=e=>!Object.hasOwn(e,'position')&&e.detail?.position===undefined;
const big=(c,n=200000)=>c.repeat(n);

/** The unmodified head class (entity-runtime.ts PendingLogicalRows at aa004ae, lines 98-112), the F1 oracle. */
const requireOk=(ok,code)=>{if(!ok)throw new Error(code);};
class HeadPendingLogicalRows {
 backing;
 constructor(temp,ledger){this.backing=new SourceIntentIndex(temp,ledger,()=>{},()=>{},()=>ledger.refuse());}
 get size(){return this.backing.size;}
 has(key){return this.backing.has(key);}
 get(key){const raw=this.backing.get(key);return raw===undefined?undefined:this.decode(raw);}
 decode(raw){const row=JSON.parse(raw);requireOk(row!==null&&typeof row==='object'&&typeof row.name==='string'&&typeof row.key==='string'&&typeof row.present==='boolean'&&typeof row.wasPresent==='boolean'&&Number.isSafeInteger(row.sequence)&&row.sequence>=-1,'LOGICAL_DELTA_PACKET');return row;}
 set(key,row){this.backing.set(key,JSON.stringify(row));return this;}
 delete(key){return this.backing.delete(key);}
 clear(){this.backing.clear();}
 *values(){for(const [,raw]of this.backing)yield this.decode(raw);}
 close(){this.backing.close();}
}

test('A3 rows bound: 4,096 rows fit (equality); the first excess spills exactly once before insertion, in map order; later rows go to the spill',()=>{
  const {l,m}=mapOn(),seen=[];l.onSample=()=>{if(m.spillPhase==='overlap')seen.push([m.size,m.installed===undefined]);};let units=0;
  try{
    for(let i=0;i<PENDING_ROWS;i++){const k='k'+i,r=row('n',String(i),i);m.set(k,r);units+=cost(k,r);}
    assert.equal(m.size,4096);assert.equal(m.units,units);assert.ok(units<PENDING_UNITS,'the rows bound is reached alone');assert.equal(m.spills,0);assert.equal(m.installed,undefined);
    m.set('k4096',row('n','4096',4096));
    assert.equal(m.spills,1);assert.ok(m.installed instanceof SourceIntentIndex);assert.deepEqual(seen,[[4096,true]],'the overlap sample saw the 4,096 copied rows and the map, before the excess row');
    assert.equal(m.size,4097);assert.equal(m.units,0);assert.equal(m.textBytes,0,'the map text is released at publication');
    m.set('k4097',row('n','4097',4097));m.delete('k3');m.set('k3',row('n','3',4098));assert.equal(m.spills,1,'later rows go straight to the spill');
    const seq=[...m.values()].map(r=>r.sequence);assert.deepEqual(seq,[...[...Array(4098).keys()].filter(i=>i!==3),4098],'map order, then the excess rows, then the re-add at the tail');
    assert.deepEqual(m.get('k4096'),row('n','4096',4096));assert.equal(m.has('k3'),true);
    var spill=m.installed;
  }finally{m.close();}
  assert.equal(closes.get(spill),1,'the spill is closed once at close');assert.equal(m.spills,1);assert.equal(m.retirements,1);
});
test('A3 units bound: 524,288 units fit (equality); one more unit spills exactly once before insertion, independently of the rows bound',()=>{
  const {l,m}=mapOn(),seen=[];l.onSample=()=>{if(m.spillPhase==='overlap')seen.push(m.size);};
  try{
    const b='x'.repeat(100000);for(let i=0;i<5;i++)m.set('k'+i,row('n',b+i,i));
    const used=m.units,left=PENDING_UNITS-used;assert.equal(used,5*(2+1+100001));
    const fill=row('n','y'.repeat(left-3),9);assert.equal(cost('kf',fill),left);
    m.set('kf',fill);assert.equal(m.units,PENDING_UNITS,'equality fits');assert.equal(m.size,6);assert.equal(m.textBytes,2*PENDING_UNITS);assert.equal(m.spills,0);
    m.set('k',row('','',10));assert.equal(m.spills,1,'one unit over the bound spills');assert.deepEqual(seen,[6]);
    assert.deepEqual([...m.values()].map(r=>r.sequence),[0,1,2,3,4,9,10]);assert.equal(m.units,0);
  }finally{m.close();}
});
test('A3 larger first row: a first row over 524,288 units spills an empty map, then goes to the spill',()=>{
  const {l,m}=mapOn(),seen=[];l.onSample=()=>{if(m.spillPhase==='overlap')seen.push(m.size);};
  try{
    m.set('k',row('n','z'.repeat(PENDING_UNITS)));assert.equal(m.spills,1);assert.deepEqual(seen,[0]);assert.equal(m.size,1);assert.equal(m.get('k').key.length,PENDING_UNITS);
    m.clear();assert.equal(m.installed,undefined);m.set('k',row('n','z'.repeat(PENDING_UNITS-2)));assert.equal(m.units,PENDING_UNITS,'after the clear the map holds the largest first row that fits');assert.equal(m.spills,1);
  }finally{m.close();}
});
test('A3 replacement at bound: equal-cost replacement at 4,096 rows and at 524,288 units fits and keeps its place; growth past the units bound spills and keeps its place',()=>{
  const a=mapOn();try{const m=a.m;for(let i=0;i<PENDING_ROWS;i++)m.set('k'+i,row('n',String(i),i));
    m.set('k5',row('n','5',99999,false,true));assert.equal(m.size,4096);assert.equal(m.spills,0);
    const order=[...m.values()];assert.equal(order[5].sequence,99999,'replaced in place');assert.equal(order[5].present,false);}finally{a.m.close();}
  const {m:u}=mapOn(),half=PENDING_UNITS/2-2;
  try{
    u.set('a',row('n','x'.repeat(half-2)));u.set('b',row('n','y'.repeat(half)));assert.equal(u.units,PENDING_UNITS-2);
    // a: 1 + 1 + (half-2) units, b: 1 + 1 + half; grow a by 2 to equality, then by one more.
    u.set('a',row('n','x'.repeat(half)));assert.equal(u.units,PENDING_UNITS,'replacement to equality fits');assert.deepEqual([...u.values()].map(r=>r.key[0]),['x','y'],'kept its place');assert.equal(u.spills,0);
    u.set('a',row('n','x'.repeat(half+1)));assert.equal(u.spills,1);assert.equal(u.get('a').key.length,half+1);assert.deepEqual([...u.values()].map(r=>r.key[0]),['x','y'],'replaced in the spill, in place');
  }finally{u.close();}
  const {m:v}=mapOn();try{v.set('a',row('n','x'.repeat(half-2)));v.set('b',row('n','y'.repeat(half)));v.set('a',row('n','x'));assert.equal(v.units,PENDING_UNITS-(2+half)+3,'a smaller replacement subtracts the old full cost');}finally{v.close();}
});
test('A3 repeated delete/re-add: order moves to the tail; delete subtracts the full cost; text is twice the full sum under staging and zero at empty',()=>{
  const {l,rt}=runtime(true),ix=rt.index;
  try{
    assert.ok(ix.pending instanceof PendingLogicalMap,'a stage-3A ledger gets the map');
    const staging=()=>l.classifiedAllocationSamples().textUtf16Bounds.staging;const base=staging();
    ix.begin();const keys=['alpha','beta','gamma','delta'];for(const k of keys)ix.set('ns',k);
    const sum=()=>{let s=0;for(const r of ix.pending.values())s+=cost(JSON.stringify([r.name,r.key]),r);return s;};
    assert.equal(ix.pending.units,sum());assert.equal(staging()-base,2*sum(),'twice the full sum (encoded key + name + key)');
    for(let i=0;i<25;i++){ix.delete('ns','beta');ix.set('ns','beta');ix.delete('ns','alpha');ix.set('ns','alpha');}
    assert.deepEqual([...ix.pending.values()].map(r=>r.key),['gamma','delta','beta','alpha'],'each re-add moved to the tail');
    assert.equal(ix.pending.units,sum());assert.equal(staging()-base,2*sum());
    for(const k of keys){ix.pending.delete(JSON.stringify(['ns',k]));}
    assert.equal(ix.pending.size,0);assert.equal(ix.pending.units,0,'the full cost was subtracted at every delete');assert.equal(staging()-base,0,'zero text at empty');
    ix.set('ns','x');ix.discard();assert.equal(ix.pending.units,0);assert.equal(staging()-base,0);
    const inv=rt.secondaryAllocationInventory().rows.find(r=>r.owner==='logicalPending');
    assert.deepEqual({...inv},{owner:'logicalPending',entries:0,indexBytes:0,descriptorBytes:0},'no spill: zero entries and bytes');
  }finally{rt.close();}
  const off=runtime(false);try{assert.ok(!(off.rt.index.pending instanceof PendingLogicalMap)&&off.rt.index.pending.backing instanceof SourceIntentIndex,'option off: the head file-backed rows (D7)');}finally{off.rt.close();}
});
test('A3 committed remove then add: ordered values at both commit passes (deletes before inserts) and the enumeration order equal the head class, also across a spill',()=>{
  const trace=(stage3A,spill)=>{
    const {rt}=runtime(stage3A),ix=rt.index,log=[];
    const del=ix.deleteCommitted.bind(ix),put=ix.putCommitted.bind(ix);
    ix.deleteCommitted=(n,k)=>{log.push(['delete',n,k]);return del(n,k);};ix.putCommitted=(n,k,s)=>{log.push(['put',n,k,s]);return put(n,k,s);};
    try{
      ix.begin();for(const k of ['a','b','c','d'])ix.set('ns',k);ix.set('other','a');log.push(['pending',...[...ix.pending.values()].map(r=>JSON.stringify(r))]);ix.commit();log.push(['commit']);
      ix.begin();ix.delete('ns','b');ix.set('ns','b');ix.delete('ns','a');ix.set('ns','e');ix.delete('ns','e');ix.set('ns','a');ix.delete('ns','c');ix.set('ns','f');ix.delete('ns','b');ix.delete('other','a');ix.set('ns','x');ix.delete('ns','x');ix.set('ns','x');
      if(spill){for(const c of ['p','q','r'])ix.set('big',big(c));ix.delete('ns','f');ix.set('ns','f');ix.set('ns','y');ix.delete('big','q');log.push(['spilled',stage3A?ix.pending.spills:1]);}
      log.push(['pending',...[...ix.pending.values()].map(r=>JSON.stringify(r))],['keys',...ix.keys('ns')]);ix.commit();log.push(['commit']);
      ix.begin();ix.set('ns','gone');ix.delete('ns','d');ix.discard();
      ix.begin();for(let i=0;i<3;i++){ix.delete('ns','f');ix.set('ns','f');}log.push(['keys',...ix.keys('ns')]);ix.commit();
      log.push(['final',...ix.keys('ns')],['other',...ix.keys('other')],['sizes',ix.size('ns'),ix.size('other')]);
    }finally{rt.close();}
    return log;
  };
  const head=trace(false,false),map=trace(true,false);
  assert.deepEqual(map,head);
  assert.deepEqual(trace(true,true),trace(false,true),'the same with a spill in the middle of the event');
  const c1=head.findIndex(x=>x[0]==='commit'),second=head.slice(c1+1,head.findIndex((x,i)=>i>c1&&x[0]==='commit'));const firstPut=second.findIndex(x=>x[0]==='put'),lastDelete=second.findLastIndex(x=>x[0]==='delete');
  assert.ok(lastDelete>=0&&firstPut>lastDelete,'every delete pass entry precedes every insert pass entry');
});
test('A3 no pending OS creates on a nonspill event: the stage-3A map creates no file (only a spilled event does); the head class creates one at every event',()=>{
  const cjs=createRequire(import.meta.url)('node:fs'),original=cjs.openSync;let creates=0;
  const count=stage3A=>{const {rt}=runtime(stage3A),ix=rt.index,perEvent=[];
    try{for(let e=0;e<12;e++){const before=creates;ix.begin();ix.set('ns','k'+e);ix.set('ns2','k'+e);ix.delete('ns','k'+e);if(e===5)for(const c of ['p','q','r'])ix.set('big',big(c));ix.discard();perEvent.push(creates-before);}}finally{rt.close();}
    return perEvent;};
  const createFlags=cjs.constants.O_CREAT | (process.platform==='linux' ? 0o20000000 : 0);
  cjs.openSync=function(file,flags,...rest){
    const fd=original.call(this,file,flags,...rest);
    if(typeof flags==='number'&&(flags & createFlags)!==0)creates++;
    return fd;
  };syncBuiltinESMExports();
  let map,head;try{map=count(true);head=count(false);}finally{cjs.openSync=original;syncBuiltinESMExports();}
  assert.deepEqual(map.filter((n,e)=>e!==5),Array(11).fill(0),'stage-3A: no OS create at any nonspill event, also after a spilled one');assert.ok(map[5]>=1,'the spilled event creates its spill files');
  assert.ok(head.every(n=>n>=1),'the head class creates its packet file at every event (the measurement works): '+head);
});

/** F1: seeded randomized model test against the head class after every operation. */
function mulberry32(a){return()=>{a|=0;a=a+0x6D2B79F5|0;let t=Math.imul(a^a>>>15,1|a);t=t+Math.imul(t^t>>>7,61|t)^t;return((t^t>>>14)>>>0)/4294967296;};}
export function modelRun(seed,operations,{makeMap=()=>new PendingLogicalMap(temp(),new OwnerMemoryLedger({stage3A:true})),keyLength=()=>0}={}){
  const rand=mulberry32(seed),pick=a=>a[Math.floor(rand()*a.length)],l=new OwnerMemoryLedger(),oracle=new HeadPendingLogicalRows(temp(),l),map=makeMap();
  const names=['ns','cap','other'],keys=[...Array(24).keys()].map(i=>'m'+i);let sequence=0;const ops={};
  const randomRow=()=>{const name=pick(names),key=pick(keys)+'x'.repeat(keyLength(rand));return [JSON.stringify([name,key]),{name,key,present:rand()<0.7,wasPresent:rand()<0.5,sequence:rand()<0.1?-1:sequence++}];};
  const live=()=>[...oracle.values()].map(r=>JSON.stringify([r.name,r.key]));
  const check=(label)=>{
    assert.equal(map.size,oracle.size,label+': size');
    const a=[...map.values()],b=[...oracle.values()];assert.deepEqual(a,b,label+': values in order');
    let units=0;for(const r of b)units+=cost(JSON.stringify([r.name,r.key]),r);
    if(map.installed===undefined){assert.equal(map.units,units,label+': units are the full sum');assert.equal(map.textBytes,2*units,label+': text twice the units');}
    else{assert.equal(map.units,0,label+': no map text while spilled');assert.equal(map.installed.size,b.length,label+': spill size');}
    for(let i=0;i<3;i++){const [k]=randomRow();assert.deepEqual(map.get(k),oracle.get(k),label+': get');assert.equal(map.has(k),oracle.has(k),label+': has');}
  };
  const mutate=()=>{const r=rand(),present=live();
    if(r<0.45||present.length===0){const [k,v]=randomRow();map.set(k,v);oracle.set(k,v);return 'set';}
    if(r<0.6){const k=pick(present),old=oracle.get(k),v={...old,present:!old.present,sequence:sequence++};map.set(k,v);oracle.set(k,v);return 'replace';}
    if(r<0.75){const k=pick(present);assert.equal(map.delete(k),oracle.delete(k));return 'delete';}
    if(r<0.8){const [k]=randomRow();assert.equal(map.delete(k),oracle.delete(k));return 'delete-any';}
    const k=pick(present),old=oracle.get(k),v={...old,sequence:sequence++};assert.equal(map.delete(k),oracle.delete(k));map.set(k,v);oracle.set(k,v);return 're-add';};
  for(let n=0;n<operations;n++){
    const r=rand();let op;
    if(r<0.04){map.clear();oracle.clear();op='clear';}
    else if(r<0.12){op='iterate';const a=map.values(),b=oracle.values(),changes=()=>(map.spills??0)+(map.retirements??0),start=changes();
      for(let step=0;;step++){const x=a.next(),y=b.next();assert.deepEqual(x,y,'op '+n+' iterate step '+step);if(x.done)break;
        if(rand()<0.3)op+=':'+mutate();
        // The product contract (PSEUDOCODE-06 A3; LogicalIndex.keys): an iteration does not continue across a change of
        // representation (a spill or a retirement); keys() restarts after any mutation. Such an iteration is abandoned.
        if(changes()!==start){a.return();b.return();op+=':representation-changed';break;}
        if(rand()<0.1){a.return();b.return();op+=':abandon';break;}}}
    else op=mutate();
    ops[op.split(':')[0]]=(ops[op.split(':')[0]]??0)+1;
    check('seed '+seed+' op '+n+' '+op);
  }
  ops.spills=map.spills??0;ops.retirements=map.retirements??0;map.close();oracle.close();return ops;
}
test('F1 model test: the pending map equals the head class after every operation (seeded; seed in the TAP receipt)',t=>{
  const seed=process.env.IRONTRELLIS_TEST_F1_SEED===undefined?0x3a12f1:Number(process.env.IRONTRELLIS_TEST_F1_SEED);
  t.diagnostic('F1 seed '+seed+' (0x'+seed.toString(16)+')');
  const ops=modelRun(seed,2500);t.diagnostic('F1 operations '+JSON.stringify(ops));
  for(const op of ['set','replace','delete','delete-any','re-add','clear','iterate'])assert.ok(ops[op]>0,'operation '+op+' exercised');
});
test('F1 model test with spill: the pending map equals the head class after every operation across spills and retirements (seeded; seed in the TAP receipt)',t=>{
  const seed=process.env.IRONTRELLIS_TEST_F1_SPILL_SEED===undefined?0x3a13f1:Number(process.env.IRONTRELLIS_TEST_F1_SPILL_SEED);
  t.diagnostic('F1 spill seed '+seed+' (0x'+seed.toString(16)+')');
  const ops=modelRun(seed,1500,{keyLength:rand=>rand()<0.2?80000+Math.floor(rand()*70000):0});t.diagnostic('F1 spill operations '+JSON.stringify(ops));
  for(const op of ['set','replace','delete','delete-any','re-add','clear','iterate'])assert.ok(ops[op]>0,'operation '+op+' exercised');
  assert.ok(ops.spills>=5&&ops.retirements>=5,'spills '+ops.spills+', retirements '+ops.retirements);
});

// A4 (TESTS-06): spill construction faults and successor changes. "F": the owner is marked failed, so a latched stage-3A
// ledger closes FAILED. Every acquired SourceIntentIndex is closed exactly once; no work file stays registered.
const failedLedger=l=>{l.close();return l.closeOutcome().disposition;};
const threeRows=m=>{for(let i=0;i<3;i++)m.set('k'+i,row('n','v'+i,i));};
test('A4 spill, the second copied row fails with IO: IO primary, no position, F; the candidate is closed once, nothing published or leaked',()=>{
  const {l,m}=mapOn();l.latchSealEligibility();threeRows(m);const fault=EIO('second copied row'),before=new Set(closes.keys());
  packetFault={n:2,error:fault};l.onSample=()=>{if(l.refusing)throw new Error('SPILL_SAMPLE');};
  let e;try{m.set('big',row('n',big('b',PENDING_UNITS)));}catch(x){e=x;}
  assert.ok(isIO(e,fault),'IO primary: '+e);assert.ok(noPosition(e));assert.equal(Object.hasOwn(e,'cleanupErrors'),false);
  assert.equal(l.refusals,0,'the spill marks the owner failed without a refusal sample (note question 5)');l.onSample=undefined;
  const candidates=[...closes.keys()].filter(x=>!before.has(x));assert.equal(candidates.length,1,'one candidate acquired');assert.equal(closes.get(candidates[0]),1,'closed once');
  assert.equal(m.installed,undefined);assert.equal(m.spills,0);assert.equal(m.size,3,'the map still holds its rows');
  m.close();assert.equal(closes.get(candidates[0]),1,'not closed again');assert.equal(l.workFileInputs().activeFileInstances,0,'no work file left');
  assert.equal(failedLedger(l),'FAILED');
});
test('A4 spill, the second copied row fails with IO and the candidate close fails: IO primary, the close fault secondary, closed once',()=>{
  const {l,m}=mapOn();l.latchSealEligibility();threeRows(m);const fault=EIO('second copied row'),closeFailure=EIO('candidate close'),before=new Set(closes.keys());
  packetFault={n:2,error:fault};closeFault=closeFailure;
  let e;try{m.set('big',row('n',big('b',PENDING_UNITS)));}catch(x){e=x;}
  assert.ok(isIO(e,fault),'IO primary');assert.ok(noPosition(e));assert.deepEqual(e.cleanupErrors,[closeFailure],'the close fault is attached');
  const candidates=[...closes.keys()].filter(x=>!before.has(x));assert.equal(candidates.length,1);assert.equal(closes.get(candidates[0]),1);
  m.close();assert.equal(closes.get(candidates[0]),1);assert.equal(failedLedger(l),'FAILED');
});
test('A4 spill, the complete-overlap sample fails with SPILL_SAMPLE: primary, no position, F; the candidate is closed once',()=>{
  const {l,m}=mapOn();l.latchSealEligibility();threeRows(m);const fault=new Error('SPILL_SAMPLE'),before=new Set(closes.keys());let fired=0;
  l.onSample=()=>{if(m.spillPhase==='overlap'&&fired++===0)throw fault;};
  assert.throws(()=>m.set('big',row('n',big('b',PENDING_UNITS))),x=>x===fault&&noPosition(x)&&!Object.hasOwn(x,'cleanupErrors'));
  const candidates=[...closes.keys()].filter(x=>!before.has(x));assert.equal(candidates.length,1);assert.equal(closes.get(candidates[0]),1);
  assert.equal(m.installed,undefined);l.onSample=undefined;m.close();assert.equal(closes.get(candidates[0]),1);assert.equal(l.workFileInputs().activeFileInstances,0);
  assert.equal(failedLedger(l),'FAILED');
});
test('A4 spill, the scope-exit sample fails with SPILL_SAMPLE: primary, no position, F; the published spill stays owned and its retirement closes it once',()=>{
  const {l,m}=mapOn();l.latchSealEligibility();threeRows(m);const fault=new Error('SPILL_SAMPLE');let fired=0;
  l.onSample=()=>{if(m.spillPhase==='installed'&&fired++===0)throw fault;};
  assert.throws(()=>m.set('big',row('n',big('b',PENDING_UNITS))),x=>x===fault&&noPosition(x));
  const spill=m.installed;assert.ok(spill instanceof SourceIntentIndex,'published before the exit sample');assert.equal(closes.get(spill)??0,0,'not closed by the failed spill');
  l.onSample=undefined;m.clear();assert.equal(closes.get(spill),1);m.close();assert.equal(closes.get(spill),1);assert.equal(l.workFileInputs().activeFileInstances,0);
  assert.equal(failedLedger(l),'FAILED');
});
test('A4 / note question 5: a failure inside the published spill whose failed() (ledger.refuse) sample throws keeps the original error primary and attaches the sample error',()=>{
  const {l,m}=mapOn();threeRows(m);m.set('big',row('n',big('b',PENDING_UNITS)));assert.equal(m.spills,1);
  const fault=EIO('spill write'),sampleFault=new Error('SPILL_SAMPLE');l.onSample=()=>{if(l.refusing)throw sampleFault;};packetFault={n:1,error:fault};
  let e;try{m.set('later',row('n','later',7));}catch(x){e=x;}
  assert.ok(isIO(e,fault),'IO primary: '+e);assert.deepEqual(e.cleanupErrors,[sampleFault]);
  l.onSample=undefined;m.close();
});
test('note question 5: SourceIntentIndex guard: on a stage-3A ledger an error from failed() is attached and the original stays primary; other ledgers unchanged',()=>{
  const failure=new Error('FAILED_CALLBACK');
  const on=new SourceIntentIndex(temp(),new OwnerMemoryLedger({stage3A:true}),()=>{},()=>{},()=>{throw failure;});
  try{assert.throws(()=>on.set(1,'v'),e=>e.message==='SOURCE_INDEX_STRING_REQUIRED'&&e.cleanupErrors?.[0]===failure);}finally{on.close();}
  const off=new SourceIntentIndex(temp(),new OwnerMemoryLedger(),()=>{},()=>{},()=>{throw failure;});
  try{assert.throws(()=>off.set(1,'v'),e=>e===failure,'option off: today\'s behavior');}finally{off.close();}
});
test('A4 success: post-install growth (a new lookup chunk), compaction and later growth are each visible at the next sample; old plus new high water seen',()=>{
  const {l,m}=mapOn(),v=new CompositeBackingVersion(),provider=()=>m.privateMemoryBuffers(),version=()=>v.read([m.backingIdentity,m.memoryBackingVersion]);
  l.registerCounted('logicalPending',provider,version,'tables');l.registerTextBound('logicalPendingText',()=>m.textBytes,'staging');
  class WalkEveryTime extends OwnerMemoryLedger{registerVersioned(name,p,_v,line){this.register(name,p,line);}}
  const trusted=new OwnerMemoryLedger(),walked=new WalkEveryTime();trusted.registerCounted('p',provider,version,'tables');walked.registerVersioned('p',provider,version,'tables');
  const setOf=()=>new Set([...provider()].map(b=>b.buffer)),bytes=()=>[...setOf()].reduce((a,b)=>a+b.byteLength,0);let lastV=version(),lastSet=setOf(),moves=0;
  const check=label=>{trusted.sample();walked.sample();l.sample();assert.deepEqual(trusted.classifiedBacking(),walked.classifiedBacking(),label);
    const now=version(),s=setOf();if(s.size!==lastSet.size||[...s].some(b=>!lastSet.has(b))){assert.notEqual(now,lastV,label+': the buffer set moved without the counter');moves++;}lastV=now;lastSet=s;};
  try{
    threeRows(m);check('map');m.set('big',row('n',big('b',PENDING_UNITS)));assert.equal(m.spills,1);check('spilled');
    const lookup0=m.installed.lookup.allocatedBytes;let i=0;
    while(m.installed.lookup.allocatedBytes===lookup0&&i<20000){m.set('g'+i,row('n','g'+i,100+i));i++;if(i%64===0)check('growth '+i);}
    assert.ok(m.installed.lookup.allocatedBytes>lookup0,'a new lookup chunk after installation');check('new lookup chunk');
    const metrics=()=>m.installed.workFileMetrics(),c0=metrics().publishedCompactions;let j=0,before=0;
    while(metrics().publishedCompactions===c0&&j<i){before=bytes();m.delete('g'+j);j++;}
    assert.ok(metrics().publishedCompactions>c0,'the installed spill compacted');const after=bytes();check('compacted');
    assert.ok(l.classifiedAllocationSamples().peaks.tables>=before+after,'old plus new high water: '+l.classifiedAllocationSamples().peaks.tables+' >= '+before+' + '+after);
    for(let k=0;k<300;k++){m.set('h'+k,row('n','h'+k,50000+k));if(k%50===0)check('later growth '+k);}check('later growth');
    m.clear();check('retired');assert.equal(bytes(),0);
  }finally{m.close();}
  check('closed');assert.ok(moves>=4,'moves '+moves);
});
test('A5 (3A part): spill, then discard, clear or close: each spill is closed directly and exactly once; an open spill iterator is finished first',()=>{
  const {rt,l}=runtime(true),ix=rt.index,before=new Set(closes.keys()),spills=()=>[...closes.keys()].filter(x=>!before.has(x));let s1,s2,s3;
  try{
    ix.begin();ix.set('ns','a');for(const c of ['p','q','r'])ix.set('big',big(c));s1=ix.pending.installed;assert.ok(s1);
    const inv=rt.secondaryAllocationInventory().rows.find(r=>r.owner==='logicalPending');
    assert.deepEqual({...inv},{owner:'logicalPending',entries:4,indexBytes:s1.lookup.allocatedBytes,descriptorBytes:s1.rows.allocatedBytes},'the inventory reports the installed spill');assert.ok(inv.indexBytes>0&&inv.descriptorBytes>0);
    assert.equal(rt.indexEntryCensus().values.logicalPendingEntries,4);
    ix.discard();assert.equal(closes.get(s1),1,'discard closes it once');assert.equal(ix.pending.installed,undefined);
    ix.begin();for(const c of ['p','q','r'])ix.set('big',big(c));s2=ix.pending.installed;
    const it=ix.pending.values();assert.equal(it.next().value.key[0],'p');assert.equal(s2['iterators'],1,'one open spill iterator');
    ix.pending.clear();assert.equal(s2['iterators'],0,'finished before release');assert.equal(closes.get(s2),1,'clear closes it once');assert.deepEqual(it.next(),{done:true,value:undefined},'the open spill iterator was finished before the spill was released');
    ix.discard();ix.begin();for(const c of ['p','q','r'])ix.set('big',big(c));s3=ix.pending.installed;
  }finally{rt.close();}
  assert.equal(closes.get(s3),1,'close closes it once');assert.ok([s1,s2,s3].every(s=>spills().includes(s))&&spills().every(s=>closes.get(s)===1),'every index acquired by this runtime, the three spills included, closed exactly once');
  assert.equal(l.workFileInputs().activeFileInstances,0,'no work file left');
});

test('R14 retirement release order (Astra 20261118T110830Z): both spill file closes fail after releasing; the packet error stays primary, the descriptor error is attached second; each close once, no work file left, F; option-off close unchanged (D7)',()=>{
  const failAfterClose=(file,label,error,order)=>{const original=file.close;file.close=function(){order.push(label);original.call(this);throw error;};};
  const {l,m}=mapOn();l.latchSealEligibility();
  for(const c of ['p','q','r'])m.set(c,row('synthetic',big(c)));
  const spill=m.installed,order=[],first=new Error('TEST packet WorkFile close'),second=new Error('TEST descriptor WorkFile close');assert.ok(spill);
  failAfterClose(spill.file,'packet',first,order);failAfterClose(spill.rows.file,'descriptor',second,order);
  let caught;try{m.clear();}catch(e){caught=e;}
  assert.equal(caught,first,'the packet release failed first and stays primary');
  assert.deepEqual(caught.cleanupErrors,[second],'the descriptor release error is attached second');
  assert.deepEqual(order,['packet','descriptor'],'both closes called once, packet then descriptor');
  assert.equal(m.installed,undefined);m.close();assert.deepEqual(order,['packet','descriptor'],'no second release');
  assert.equal(l.workFileInputs().activeFileInstances,0,'no work file left');
  l.close();assert.equal(l.closeOutcome().disposition,'FAILED');
  // Option off (ruling D7): today's nested finally; both closes run once and the later descriptor error replaces the first.
  const off=new OwnerMemoryLedger(),ix=new SourceIntentIndex(temp(),off,()=>{},()=>{},()=>{}),o2=[],a=new Error('TEST packet close (off)'),b=new Error('TEST descriptor close (off)');
  ix.set('k','v');failAfterClose(ix.file,'packet',a,o2);failAfterClose(ix.rows.file,'descriptor',b,o2);
  let legacy;try{ix.close();}catch(e){legacy=e;}
  assert.equal(legacy,b,'option off: the descriptor error is thrown, as before');assert.equal(Object.hasOwn(b,'cleanupErrors'),false);assert.deepEqual(o2,['packet','descriptor']);
});

test('R14 owner close after a release error (Astra 20261118T112348Z): EIO on another logical descriptor file close; every independent release still runs, the spill is retired once, WORK_FILE_IO/EIO stays primary under ENTITY_CLOSE_FAILED, the ledger closes FAILED; option off unchanged (D7)',()=>{
  const inject=ix=>{let calls=0;const eio=Object.assign(new Error('TEST logical row close I/O'),{code:'EIO'});
    ix.rows.appendVacant(); // the descriptor file has a descriptor to close, whatever the index wrote before (3B commit 3: a page file takes whole pages, so a vacant descriptor row is written through its owner)
    ix.rows.file.hooks.fault=operation=>{if(operation!=='close')return;calls++;throw eio;};return {eio,calls:()=>calls};};
  const {rt,l}=runtime(true),ix=rt.index,releases=[];let spill,counts,fault,thrown,observed;
  try{
    l.latchSealEligibility();ix.begin();for(const c of ['p','q','r'])ix.set('synthetic',big(c));
    spill=ix.pending.installed;counts=ix.counts.backing;assert.ok(spill);assert.ok(spill.file.length>0&&spill.rows.file.length>0);
    for(const [name,f] of [['packet',spill.file],['descriptor',spill.rows.file]]){const normal=f.close;f.close=function(){releases.push(name);return normal.call(this);};}
    fault=inject(ix);
    try{rt.close();}catch(e){thrown=e;}
    observed={releases:[...releases],installed:ix.pending.installed,spillCloses:closes.get(spill),countsCloses:closes.get(counts),active:(()=>{try{return l.workFileInputs().activeFileInstances;}catch(e){return e.message;}})(),outcome:l.closeOutcome()};
  }finally{ix.pending.close();} // test cleanup only, after the observation
  assert.equal(fault.calls(),1,'the injected close fault ran once');
  assert.ok(thrown instanceof AggregateError);assert.equal(thrown.message,'ENTITY_CLOSE_FAILED','the public boundary is unchanged');
  assert.equal(thrown.errors.length,1);assert.ok(isIO(thrown.errors[0],fault.eio),'WORK_FILE_IO/EIO, caused by the injected error, is the primary release error');
  assert.equal(thrown.errors[0].message,'WORK_FILE_IO');assert.equal(Object.hasOwn(thrown.errors[0],'cleanupErrors'),false,'no later release failed');
  assert.deepEqual(observed.releases,['packet','descriptor'],'both spill releases happened during the owner close, once');
  assert.equal(observed.installed,undefined,'index.pending no longer owns the spill');assert.equal(observed.spillCloses,1,'the spill retired once');
  assert.equal(observed.countsCloses,1,'the counts release after the failed one also ran');
  assert.equal(observed.active,0,'no work file left');
  assert.deepEqual({...observed.outcome,errors:[...observed.outcome.errors]},{disposition:'FAILED',errors:[]},'the ledger was marked failed before the owner closed it');
  assert.deepEqual(releases,['packet','descriptor'],'the test cleanup released nothing again');
  // Any owner release failure, not only the logical index's: EIO on the foreign index's packet file close.
  {const o=runtime(true),f=o.rt.foreignIndex.file,eio=Object.assign(new Error('TEST foreign close I/O'),{code:'EIO'});let calls=0,e2;o.l.latchSealEligibility();
   f.append(Buffer.alloc(4));f.hooks.fault=operation=>{if(operation!=='close')return;calls++;throw eio;};
   try{o.rt.close();}catch(e){e2=e;}
   assert.equal(calls,1);assert.equal(e2.message,'ENTITY_CLOSE_FAILED');assert.equal(e2.errors.length,1);assert.ok(isIO(e2.errors[0],eio));
   assert.equal(o.l.closeOutcome().disposition,'FAILED','an owner release failure marks the ledger failed before it closes');}
  // Option off (ruling D7): the same fault gives the same public error; the ledger keeps no disposition.
  const off=runtime(false),oix=off.rt.index,ofault=inject(oix);let othrown;
  try{off.rt.close();}catch(e){othrown=e;}finally{try{oix.counts.close();}finally{oix.pending.close();}}
  assert.equal(ofault.calls(),1);assert.equal(othrown.message,'ENTITY_CLOSE_FAILED');assert.equal(othrown.errors.length,1);assert.ok(isIO(othrown.errors[0],ofault.eio));
  assert.equal(off.l.closeOutcome().disposition,'UNRECORDED');
});

test('3A commit 19: a throw in the frame, five, eventRecords or selector close no longer skips the later components or the ledger close; stage-3A: ENTITY_CLOSE_FAILED with the errors in order, FAILED (option off: next row)',()=>{
  const watch=(rt,l,inject)=>{const calls=[];for(const name of ['frame','five','eventRecords','selector']){const x=rt[name],normal=x.close;x.close=function(){calls.push(name);const r=normal.call(this);if(inject[name])throw inject[name];return r;};}
    const lc=l.close;l.close=function(){calls.push('ledger');return lc.call(this);};return calls;};
  for(const stage3A of [true]){
    const {rt,l}=runtime(stage3A),boom=new Error('TEST frame close');if(stage3A)l.latchSealEligibility();
    const calls=watch(rt,l,{frame:boom});let thrown;try{rt.close();}catch(e){thrown=e;}
    assert.deepEqual(calls,['frame','five','eventRecords','selector','ledger'],'every later component and the ledger close still ran (stage3A '+stage3A+')');
    assert.ok(thrown instanceof AggregateError);assert.equal(thrown.message,'ENTITY_CLOSE_FAILED');assert.deepEqual(thrown.errors,[boom]);
    assert.equal(l.closeOutcome().disposition,stage3A?'FAILED':'UNRECORDED');assert.equal(l.workFileInputs().activeFileInstances,0,'no work file left');
  }
  // Order: an earlier component's WORK_FILE_IO stays first, a later selector error follows it.
  const {rt,l}=runtime(true),f=rt.foreignIndex.file,eio=Object.assign(new Error('TEST foreign close I/O'),{code:'EIO'}),sel=new Error('TEST selector close');l.latchSealEligibility();
  f.append(Buffer.alloc(4));f.hooks.fault=operation=>{if(operation==='close')throw eio;};
  const calls=watch(rt,l,{selector:sel});let thrown;try{rt.close();}catch(e){thrown=e;}
  assert.deepEqual(calls,['frame','five','eventRecords','selector','ledger']);
  assert.equal(thrown.message,'ENTITY_CLOSE_FAILED');assert.equal(thrown.errors.length,2);assert.ok(isIO(thrown.errors[0],eio),'the first error stays primary');assert.equal(thrown.errors[1],sel,'the later error follows in order');
  assert.equal(l.closeOutcome().disposition,'FAILED');
});

test('3A commit 21 (Coordinator ruling C, D7): option off, a throw in one of the four closes reaches the caller bare, the same error as before 3A (aa004ae), and the later closes and the ledger close still run',()=>{
  const watch=(rt,l,inject)=>{const calls=[];for(const name of ['frame','five','eventRecords','selector']){const x=rt[name],normal=x.close;x.close=function(){calls.push(name);const r=normal.call(this);if(inject[name])throw inject[name];return r;};}
    const lc=l.close;l.close=function(){calls.push('ledger');return lc.call(this);};return calls;};
  {const {rt,l}=runtime(false),boom=Object.assign(new Error('TEST frame close'),{code:'TEST_FRAME_CLOSE'}),later=new Error('TEST eventRecords close');
   const calls=watch(rt,l,{frame:boom,eventRecords:later});let thrown;try{rt.close();}catch(e){thrown=e;}
   assert.equal(thrown,boom,'the first of the four errors itself, not wrapped');assert.equal(thrown.constructor,Error);assert.equal(thrown.code,'TEST_FRAME_CLOSE');assert.equal(thrown.message,'TEST frame close');
   assert.equal(Object.hasOwn(thrown,'cleanupErrors'),false,'later errors are not attached (option off)');
   assert.deepEqual(calls,['frame','five','eventRecords','selector','ledger'],'the later closes and the ledger close still run');
   assert.equal(l.closeOutcome().disposition,'UNRECORDED');assert.equal(l.workFileInputs().activeFileInstances,0,'no work file left');}
  // An earlier component error and a selector throw: before 3A the selector error escaped bare; it still does.
  {const {rt,l}=runtime(false),f=rt.foreignIndex.file,eio=Object.assign(new Error('TEST foreign close I/O'),{code:'EIO'}),sel=new Error('TEST selector close');
   f.append(Buffer.alloc(4));f.hooks.fault=operation=>{if(operation==='close')throw eio;};
   const calls=watch(rt,l,{selector:sel});let thrown;try{rt.close();}catch(e){thrown=e;}
   assert.equal(thrown,sel,'the selector error, bare, as before 3A');assert.deepEqual(calls,['frame','five','eventRecords','selector','ledger']);}
});

test('3A commit 22 (Astra 20261118T123230Z): stage-3A, a component close error and a later ledger close error: ENTITY_CLOSE_FAILED stays primary with the component error first and the ledger error attached; ledger-only and option-off shapes unchanged',()=>{
  const setup=(stage3A,component)=>{const {rt,l}=runtime(stage3A),audit=new Error('TEST ledger close audit'),eio=Object.assign(new Error('TEST foreign close I/O'),{code:'EIO'});if(stage3A)l.latchSealEligibility();
    if(component){const f=rt.foreignIndex.file;f.append(Buffer.alloc(4));f.hooks.fault=operation=>{if(operation==='close')throw eio;};}
    const normal=l.audit;let armed=false;const lc=l.close;l.close=function(){armed=true;try{return lc.call(this);}finally{armed=false;}};
    l.audit=function(...a){if(armed)throw audit;return normal.apply(this,a);};
    let thrown;try{rt.close();}catch(e){thrown=e;}return {l,thrown,audit,eio};};
  {const {l,thrown,audit,eio}=setup(true,true);
   assert.ok(thrown instanceof AggregateError);assert.equal(thrown.message,'ENTITY_CLOSE_FAILED','the component aggregate stays primary');
   assert.equal(thrown.errors.length,1);assert.ok(isIO(thrown.errors[0],eio),'the component WORK_FILE_IO/EIO first');
   assert.deepEqual(thrown.cleanupErrors,[audit],'the ledger close error is attached after it');
   const o=l.closeOutcome();assert.equal(o.disposition,'FAILED');assert.deepEqual([...o.errors],[audit]);assert.equal(l.workFileInputs().activeFileInstances,0,'no work file left');}
  {const {l,thrown,audit}=setup(true,false);assert.equal(thrown,audit,'no component error: the ledger-only failure shape');assert.equal(Object.hasOwn(audit,'cleanupErrors'),false);assert.equal(l.closeOutcome().disposition,'FAILED');}
  {const {thrown,audit}=setup(false,true);assert.equal(thrown,audit,'option off: unchanged (the ledger close error replaces the component aggregate, as before 3A)');assert.equal(Object.hasOwn(audit,'cleanupErrors'),false);}
});

test('3A commit 23 (ruling C edge case 2, test only): option off, a throw in one of the four closes and a ledger close error: the four-close error reaches the caller bare (as at aa004ae), the ledger close error is dropped, and the later closes and the ledger close still run',()=>{
  const {rt,l}=runtime(false),boom=Object.assign(new Error('TEST five close'),{code:'TEST_FIVE_CLOSE'}),audit=new Error('TEST ledger close audit');const calls=[];
  for(const name of ['frame','five','eventRecords','selector']){const x=rt[name],normal=x.close;x.close=function(){calls.push(name);const r=normal.call(this);if(name==='five')throw boom;return r;};}
  const normalAudit=l.audit;let armed=false,auditThrows=0;const lc=l.close;
  l.close=function(){calls.push('ledger');armed=true;try{return lc.call(this);}finally{armed=false;}};
  l.audit=function(...a){if(armed){auditThrows++;throw audit;}return normalAudit.apply(this,a);};
  let thrown;try{rt.close();}catch(e){thrown=e;}
  assert.equal(thrown,boom,'the four-close error itself');assert.equal(thrown.constructor,Error);assert.equal(thrown.code,'TEST_FIVE_CLOSE');assert.equal(thrown.message,'TEST five close');
  assert.equal(Object.hasOwn(thrown,'cleanupErrors'),false,'nothing attached');assert.ok(!(thrown instanceof AggregateError));
  assert.equal(auditThrows,1,'the ledger close ran and its error was raised');assert.equal(Object.hasOwn(audit,'cleanupErrors'),false);
  assert.deepEqual(calls,['frame','five','eventRecords','selector','ledger'],'the later closes and the ledger close still ran');
  assert.equal(l.closeOutcome().disposition,'UNRECORDED');assert.equal(l.workFileInputs().activeFileInstances,0,'no work file left');
});
