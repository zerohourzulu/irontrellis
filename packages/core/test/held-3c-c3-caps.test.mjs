// MEM-01 3C commit C3 (PSEUDOCODE-06 C1 and C3 "if length<=byteCap: evict to fit BOTH count and bytes then add; otherwise return
// uncached; cache may retain eligible older entries"; TESTS-06 C5; the 3C plan row C3: 64 entries, the 2 MiB byte cap): the
// eligible route's one reader caches at most 64 decoded events and 2,097,152 bytes of held line (LF included), evicting the
// least recently used entry by either cap; a line longer than the byte cap is returned uncached and the entries already cached
// stay; a line of exactly the cap is cached alone. The ledger's figure for the cache (memory inputs' eventCacheLineBytes, the
// backing's cachedLineBytesPeak, counted as before) never exceeds the cap. The shared reader's new byte limit is checked before
// any I/O; the configured entry limit (eventCacheEntries) still applies, checked when the backing is built, before any line.
// Each cache row compares the reads' cold loads and hits, and the cache's entries and bytes after every read, with an LRU
// model of that rule. Lines are padded with spaces after their first brace (the same JSON value, a longer held line).
// Contrast (the parent, 6a631a11, this file copied into a parent tree): each append builds a reader of 1,024 entries with the
// head's 8 MiB rule, so the entry, byte, oversized, exact-fit, ledger and limit rows fail on their own assertions.
import test, {after} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {syncBuiltinESMExports} from 'node:module';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {recordHash} from '../src/hash.ts';
import {canonicalEncode} from '../src/canonical.ts';
import {STORE_LINE_VERSIONS} from '../src/store.ts';
import * as driver from '../src/replay-held-combined-owner.ts';
import {AuthenticatedEventReader} from '../src/s1/foundation.ts';
import {HeldEventBacking} from '../src/held-event-backing.ts';
import {entityRuntime} from '../src/entity-runtime.ts';
import {tracked} from './support/tmp.mjs';
import {SegmentedPositionTable,FORMAT2,LINE_LIMIT} from '../src/s1/foundation.ts';
import {parseLine} from '../src/store.ts';
import * as heldModule from '../src/held-event-backing.ts';
const HELD=driver.HELD_EVENT_SOURCE;
const here=path.dirname(fileURLToPath(import.meta.url)),root=path.resolve(here,'../../..');
const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'held-3c-c3-')));
const fixture=name=>JSON.parse(fs.readFileSync(path.join(root,'conformance/v2-regenerated/histories',name+'.json'),'utf8'));
/** A format-2 history file of these events (a valid record chain), each line written by serialize(row, position). */
function historyFile(events,serialize=row=>JSON.stringify(row)){
  let previousHash=null;const file=path.join(temp(),'history.jsonl');
  fs.writeFileSync(file,events.map((event,position)=>{const next=recordHash(previousHash,event,position);const row={version:STORE_LINE_VERSIONS['irontrellis-event/2'],previousHash,event,recordHash:next};previousHash=next;return serialize(row,position);}).join('\n')+'\n');
  return file;
}
/** As historyFile, with the lines at the given positions padded with spaces after their first brace to exactly the given byte
 * length (LF included): the same JSON value, a longer held line. */
function paddedFile(events,sizes){
  return historyFile(events,(row,position)=>{const text=JSON.stringify(row),want=sizes.get(position);if(want===undefined)return text;
    const pad=want-1-Buffer.byteLength(text);if(pad<0)throw new Error('line '+position+' is already '+(Buffer.byteLength(text)+1)+' bytes');return '{'+' '.repeat(pad)+text.slice(1);});
}
/** Each line's byte range in the file: [start, end) with the LF inside. */
function lineRanges(file){const bytes=fs.readFileSync(file),out=[];let start=0;for(let i=0;i<bytes.length;i++)if(bytes[i]===10){out.push([start,i+1]);start=i+1;}return out;}
const FA={name:'RecordStoreError',code:'READ_UNAVAILABLE',reason:'FACTS_UNAVAILABLE',position:undefined};
const outcome=fn=>{try{fn();return 'ok';}catch(error){return {name:error?.name,code:error?.code,reason:error?.detail?.reason,position:error?.detail?.position};}};
const tuple=error=>error===undefined?undefined:{name:error.name,code:error.code,message:error.message,detail:error.detail===undefined?undefined:{...error.detail}};
const described=error=>error===undefined?'a passing replay':error?.code+' '+error?.message;
let heldFd;
/** The held driver over a file: by default the eligible route (the private bit on a stage-3A ledger). The descriptor stays
 * open for the owner's life; close() closes both. */
function open(file,{eligible=true,ledger=()=>new OwnerMemoryLedger({stage3A:true}),plannedRoots=[],storeOptions={}}={}){
  const fd=fs.openSync(file,'r');heldFd=fd;let r;
  try{r=driver.replayHeldWithCombinedOwner(fd,{memoryLedger:ledger(),plannedRoots,storeOptions:{tempParent:temp(),...storeOptions},...(eligible?{[HELD]:true}:{})});}
  catch(error){fs.closeSync(fd);throw error;}
  return {r,fd,backing:entityRuntime(r.state)?.eventPayloads,close(){try{r.recordView?.close();}finally{fs.closeSync(fd);}}};
}
function failure(file,options){let o;try{o=open(file,options);}catch(error){return error;}o.close();return undefined;}
// ---- call-through wrappers on the held backing class and the shared reader (a row sets hooks, reset() clears them) ----
let hooks={};
const P=HeldEventBacking.prototype,ORIGINAL={};
for(const name of ['offer','append','commit','discard','registerHash']){ORIGINAL[name]=P[name];P[name]=function(...args){const h=hooks[name];return h?h.call(this,ORIGINAL[name],args):ORIGINAL[name].apply(this,args);};}
const R=AuthenticatedEventReader.prototype,READER={};
for(const name of ['get','setReadBoundary','publishProvisional','commitProvisional','discardProvisional','clearReadCache']){READER[name]=R[name];R[name]=function(...args){const h=hooks['reader.'+name];return h?h.call(this,READER[name],args):READER[name].apply(this,args);};}
// ---- descriptor faults on the held descriptor only, through node:fs's own exports (no seam key: C4 adds them) ----
const realFstat=fs.fstatSync,realRead=fs.readSync;let fstatFault,readFault,heldReads=[],heldStats=0;
fs.fstatSync=function(fd,options){
  if(fd===heldFd)heldStats++;
  const f=fstatFault;
  if(f!==undefined&&fd===heldFd&&f.when()){f.fired=(f.fired??0)+1;if(f.once)fstatFault=undefined;
    if(f.fail)throw Object.assign(new Error('EIO: i/o error, fstat'),{code:'EIO',errno:-5,syscall:'fstat'});
    const s=realFstat.call(this,fd,options);return new Proxy(s,{get(t,k){if(k==='ctimeNs')return t.ctimeNs+1n;const v=Reflect.get(t,k,t);return typeof v==='function'?v.bind(t):v;}});}
  return realFstat.call(this,fd,options);
};
fs.readSync=function(fd,buffer,...rest){
  const got=realRead.call(this,fd,buffer,...rest),f=readFault;if(fd===heldFd)heldReads.push([rest[2],rest[1]]);
  if(f!==undefined&&fd===heldFd&&got>0){const offset=rest[0]??0,at=rest[2];if(typeof at==='number'&&at<=f.at&&f.at<at+got&&f.when()){f.fired=(f.fired??0)+1;buffer[offset+f.at-at]^=f.xor;}}
  return got;
};
syncBuiltinESMExports();
after(()=>{Object.assign(P,ORIGINAL);Object.assign(R,READER);fs.fstatSync=realFstat;fs.readSync=realRead;syncBuiltinESMExports();});
const reset=()=>{hooks={};fstatFault=undefined;readFault=undefined;heldReads=[];heldStats=0;};
/** Cold loads so far (eventRereads: one per positional read of a committed line) and the cache's state. */
const cache=backing=>{const m=backing.metrics();return {cold:m.eventRereads,entries:m.cachedEvents,bytes:m.cachedLineBytes};};
/** Reads p through the backing and says whether it was a cold load (a positional read of the held line) or a hit. */
function readKind(backing,p){const before=backing.metrics().eventRereads,value=backing.get(p),after=backing.metrics().eventRereads;assert.ok(value!==undefined,'position '+p+' is readable');return after-before===1?'cold':after===before?'hit':'?';}

const ENTRIES=64,BYTES=2_097_152;
/** PSEUDOCODE-06 C3's rule as a model: LRU by entries and by bytes; a line longer than the byte cap is returned uncached. Each
 * step: [cold|hit, entries, bytes] after the read. */
function lruModel(lengths,reads,entryCap=ENTRIES,byteCap=BYTES){
  const cache=new Map();let bytes=0;
  return reads.map(p=>{
    if(cache.has(p)){cache.delete(p);cache.set(p,lengths[p]);return ['hit',cache.size,bytes];}
    const n=lengths[p];
    if(n<=byteCap){while(cache.size>=entryCap||bytes+n>byteCap){const [q,m]=cache.entries().next().value;cache.delete(q);bytes-=m;}cache.set(p,n);bytes+=n;}
    return ['cold',cache.size,bytes];
  });
}
/** One owner read of these positions after the replay (the cache starts empty: the replay's final owner read trimmed it):
 * each read's kind and the cache after it; then the backing's metrics and the owner's memory inputs. */
function scenario(file,reads,options){
  const o=open(file,options);
  try{
    heldReads=[];
    const steps=o.r.withRead(()=>reads.map(p=>{const kind=readKind(o.backing,p),c=cache(o.backing);return [kind,c.entries,c.bytes];}));
    return {steps,reads:heldReads,metrics:o.backing.metrics(),inputs:o.r.memoryInputs().values,limit:o.backing.cacheEntryLimit};
  }finally{o.close();}
}
const lengthsOf=file=>lineRanges(file).map(([a,b])=>b-a);
const loadsAt=(reads,file,p)=>{const [a]=lineRanges(file)[p];return reads.filter(([at])=>at===a).length;};

test('C3 the eligible route\'s private limits: 64 entries and 2,097,152 cached line bytes (the spool route keeps 1,024 and the head rule)',()=>{
  assert.deepEqual({entries:heldModule.HELD_EVENT_CACHE_ENTRIES,bytes:heldModule.HELD_EVENT_CACHE_BYTES},{entries:ENTRIES,bytes:BYTES});
  reset();const events=fixture('budget-set-v2'),file=historyFile(events);
  const on=open(file);try{assert.equal(on.backing.cacheEntryLimit,ENTRIES,'the held backing\'s entry limit');}finally{on.close();}
  const off=open(file,{eligible:false});try{assert.equal(off.backing.cacheEntryLimit,1024,'the spool backing\'s, as before');}finally{off.close();}
});

test('C3 the entry cap, LRU: 64 cold loads fill the cache; the 65th evicts the least recently used entry, a touched entry survives',()=>{
  reset();const events=fixture('budget-set-v2'),file=historyFile(events);
  const reads=[...Array.from({length:64},(_,p)=>p),0,64,0,1,2,63];
  const s=scenario(file,reads),model=lruModel(lengthsOf(file),reads);
  assert.deepEqual(s.steps.slice(64).map(([k])=>k),['hit','cold','hit','cold','cold','hit'],'after 0..63: 0 is a hit (touched), 64 evicts 1, so 1 and then 2 load cold, 63 is a hit');
  assert.deepEqual(s.steps,model,'every read and the cache after it, as the LRU model of 64 entries');
  assert.equal(s.metrics.cachedEventsPeak,ENTRIES);
});

test('C3 the byte cap, LRU by bytes: three 700,000-byte lines do not fit 2,097,152 bytes together; the third evicts the least recently used',()=>{
  reset();const events=fixture('budget-set-v2'),big=[200,201,202],file=paddedFile(events,new Map(big.map(p=>[p,700_000])));
  assert.deepEqual(big.map(p=>lengthsOf(file)[p]),[700_000,700_000,700_000],'precondition: the line lengths with their LF');
  const reads=[200,201,202,201,200,202,200];
  const s=scenario(file,reads);
  assert.deepEqual(s.steps,[['cold',1,700_000],['cold',2,1_400_000],['cold',2,1_400_000],['hit',2,1_400_000],['cold',2,1_400_000],['cold',2,1_400_000],['hit',2,1_400_000]],'202 evicts 200; 201 touched; 200 evicts 202; 202 evicts 201; 200 a hit');
  assert.deepEqual(s.steps,lruModel(lengthsOf(file),reads));
  assert.ok(s.metrics.cachedLineBytesPeak<=BYTES,'peak '+s.metrics.cachedLineBytesPeak);
});

test('C3 the oversized line: one byte over the cap (2,097,153 bytes with its LF) is returned uncached, so two reads are two authenticated cold loads, and the entries already cached stay',()=>{
  reset();const events=fixture('budget-set-v2'),k=150,file=paddedFile(events,new Map([[k,BYTES+1]]));
  assert.equal(lengthsOf(file)[k],BYTES+1,'precondition');
  const reads=[10,11,k,k,10,11],s=scenario(file,reads),lengths=lengthsOf(file),small=lengths[10]+lengths[11];
  assert.deepEqual(s.steps,[['cold',1,lengths[10]],['cold',2,small],['cold',2,small],['cold',2,small],['hit',2,small],['hit',2,small]],'the oversized line is never cached and evicts nothing');
  assert.deepEqual(s.steps,lruModel(lengths,reads));
  assert.equal(loadsAt(s.reads,file,k),2,'two positional reads of the oversized line');
});

test('C3 an exact fit: a line of exactly 2,097,152 bytes with its LF is cached and hit; to fit it evicts every other entry, and the next small line evicts it',()=>{
  reset();const events=fixture('budget-set-v2'),k=150,file=paddedFile(events,new Map([[k,BYTES]]));
  assert.equal(lengthsOf(file)[k],BYTES,'precondition');
  const reads=[10,11,k,k,10,k],s=scenario(file,reads),lengths=lengthsOf(file);
  assert.deepEqual(s.steps,[['cold',1,lengths[10]],['cold',2,lengths[10]+lengths[11]],['cold',1,BYTES],['hit',1,BYTES],['cold',1,lengths[10]],['cold',1,BYTES]]);
  assert.deepEqual(s.steps,lruModel(lengths,reads));
});

test('C3 the ledger\'s figures for the cache: memory inputs\' eventCacheLineBytes is the backing\'s cachedLineBytesPeak, as before, and never exceeds 2,097,152 (exactly the cap at an exact fit)',()=>{
  const events=fixture('budget-set-v2');
  for(const [label,sizes,reads,expected] of [
    ['three 700,000-byte lines',new Map([[200,700_000],[201,700_000],[202,700_000]]),[200,201,202,201,200,202,200],1_400_000],
    ['an exact fit after two small lines',new Map([[150,BYTES]]),[10,11,150,150,10,150],BYTES],
    ['an oversized line after two small lines',new Map([[150,BYTES+1]]),[10,11,150,150],undefined],
  ]){
    reset();const file=paddedFile(events,sizes),s=scenario(file,reads),lengths=lengthsOf(file);
    assert.equal(s.inputs.eventCacheLineBytes,s.metrics.cachedLineBytesPeak,label+': the memory input is the peak');
    assert.ok(s.inputs.eventCacheLineBytes<=BYTES,label+': eventCacheLineBytes '+s.inputs.eventCacheLineBytes+' within '+BYTES);
    assert.equal(s.inputs.eventCacheLineBytes,expected??lengths[10]+lengths[11],label);
  }
});

const thrown=fn=>{try{fn();return 'ok';}catch(error){return {name:error?.name,message:error?.message,code:error?.code};}};
test('C5 the shared reader\'s byte limit: -1, 0, 1.5, NaN, infinity, an unsafe integer and 8 MiB+1 are RangeError("invalid event cache byte limit") before any I/O; 1 and 8 MiB are valid; the entry limit is checked first; given an identity the reader takes no stat',()=>{
  reset();const table=new SegmentedPositionTable(),BYTE={name:'RangeError',message:'invalid event cache byte limit',code:undefined},ENTRY={name:'RangeError',message:'invalid event cache entry limit',code:undefined};
  for(const bad of [-1,0,1.5,Number.NaN,Number.POSITIVE_INFINITY,2**53,LINE_LIMIT+1])
    assert.deepEqual(thrown(()=>new AuthenticatedEventReader(-1,table,FORMAT2,parseLine,0,64,{byteLimit:bad})),BYTE,'byte limit '+bad+' on a closed descriptor: refused before the stat');
  for(const entries of [0,1025])assert.deepEqual(thrown(()=>new AuthenticatedEventReader(-1,table,FORMAT2,parseLine,0,entries,{byteLimit:0})),ENTRY,'entry limit '+entries+' first');
  assert.deepEqual(thrown(()=>new AuthenticatedEventReader(-1,table,FORMAT2,parseLine,0)),{name:'EngineError',message:'cannot read history',code:'READ_UNAVAILABLE'},'head: without options the reader stats at construction');
  const file=historyFile(fixture('budget-set-v2').slice(0,3)),fd=fs.openSync(file,'r'),size=fs.fstatSync(fd).size;heldFd=fd;
  try{
    for(const byteLimit of [1,LINE_LIMIT])assert.equal(thrown(()=>new AuthenticatedEventReader(fd,table,FORMAT2,parseLine,size,64,{byteLimit})),'ok','byte limit '+byteLimit);
    const identity=Object.freeze(Object.fromEntries(Object.entries(fs.fstatSync(fd,{bigint:true})).filter(([k])=>['dev','ino','size','mode','uid','gid','nlink','mtimeNs','ctimeNs'].includes(k))));
    heldStats=0;new AuthenticatedEventReader(fd,table,FORMAT2,parseLine,size,64,{byteLimit:BYTES,identity});
    assert.equal(heldStats,0,'bound to the given identity: no stat at construction');
    heldStats=0;new AuthenticatedEventReader(fd,table,FORMAT2,parseLine,size,64);
    assert.equal(heldStats,1,'head: one stat at construction');
  }finally{fs.closeSync(fd);reset();}
});

test('C5 the configured entry limit on the eligible route: 1, 2 and 1,024 replay as the default and cap the cache; 0 and 1,025 are RangeError("invalid event cache entry limit") when the backing is built, before any line is offered',()=>{
  const events=fixture('budget-set-v2'),file=historyFile(events),lengths=lengthsOf(file);
  const snapshot=o=>o.r.withRead(()=>{const s=o.r.state,n=s.events.length;return JSON.stringify({head:s.head,root:s.stateRoots[n-1]});});
  reset();const base=open(file);let expected;try{expected=snapshot(base);}finally{base.close();}
  for(const limit of [1,2,1024]){
    reset();const o=open(file,{storeOptions:{eventCacheEntries:limit}});
    try{assert.equal(snapshot(o),expected,'limit '+limit);assert.equal(o.backing.cacheEntryLimit,limit);}finally{o.close();}
    const reads=[0,1,2,0,1,0],s=scenario(file,reads,{storeOptions:{eventCacheEntries:limit}});
    assert.deepEqual(s.steps,lruModel(lengths,reads,limit),'limit '+limit+': the LRU model');
  }
  for(const limit of [0,1025]){
    reset();let offers=0;hooks={offer(o,a){offers++;return o.apply(this,a);}};
    let error;try{error=failure(file,{storeOptions:{eventCacheEntries:limit}});}finally{reset();}
    assert.deepEqual(thrown(()=>{throw error;}),{name:'RangeError',message:'invalid event cache entry limit',code:undefined},'limit '+limit+': got '+described(error));
    assert.equal(offers,0,'limit '+limit+': refused when the backing is built, before the first offer');
  }
});

/** xorshift32: a small seeded generator, so a failing seed can be replayed (RULINGS-07 F1's method). */
function generator(seed){let x=seed>>>0||1;return ()=>{x^=x<<13;x>>>=0;x^=x>>>17;x^=x<<5;x>>>=0;return x/4294967296;};}
test('C3 seeded model (READINESS-01 N4, RULINGS-07 F1\'s method): random reads across epochs during the replay and in later owner reads, random trims, lines from a few hundred bytes to past the byte cap; every read\'s kind and the cache after it as the LRU model, every value as the fixture',t=>{
  const seed=Number(process.env.IRONTRELLIS_C3_SEED??20261122);const rnd=generator(seed),pick=n=>Math.floor(rnd()*n);
  const events=fixture('budget-set-v2'),sizes=new Map();
  for(let i=0;i<14;i++)sizes.set(1+pick(events.length-1),[100_000,400_000,650_000,1_048_576,1_200_000,BYTES,BYTES+1][pick(7)]);
  const file=paddedFile(events,sizes),lengths=lengthsOf(file),expected=events.map(e=>canonicalEncode(e));
  reset();const steps=[],model={cache:new Map(),bytes:0};
  const modelRead=p=>{const c=model.cache;if(c.has(p)){c.delete(p);c.set(p,lengths[p]);return ['hit',c.size,model.bytes];}const n=lengths[p];
    if(n<=BYTES){while(c.size>=ENTRIES||model.bytes+n>BYTES){const [q,m]=c.entries().next().value;c.delete(q);model.bytes-=m;}c.set(p,n);model.bytes+=n;}return ['cold',c.size,model.bytes];};
  const modelTrim=()=>{model.cache.clear();model.bytes=0;};
  const check=(backing,p,where)=>{const before=backing.metrics().eventRereads,value=backing.get(p),c=cache(backing);
    const got=[backing.metrics().eventRereads-before===1?'cold':'hit',c.entries,c.bytes],want=modelRead(p);steps.push([where,p,...got]);
    assert.deepEqual(got,want,'seed '+seed+' '+where+' read of '+p);assert.equal(canonicalEncode(value),expected[p],'seed '+seed+' value of '+p);};
  hooks={offer(o,a){
    const p=a[0];
    if(p>0){for(let i=pick(4);i>0;i--)check(this,pick(p),'replay@'+p);if(rnd()<0.05){this.trimReadCache();modelTrim();steps.push(['trim@'+p]);}}
    return o.apply(this,a);
  }};
  let o;try{o=open(file);}finally{hooks={};}
  try{
    modelTrim();// the replay's final owner read trims the cache
    for(let scope=0;scope<6;scope++){o.r.withRead(()=>{for(let i=40+pick(80);i>0;i--)check(o.backing,pick(events.length),'read'+scope);});modelTrim();}
    const m=o.backing.metrics();
    assert.ok(m.cachedEventsPeak<=ENTRIES&&m.cachedLineBytesPeak<=BYTES,'seed '+seed+': peaks within both caps');
    assert.equal(m.readerEpochs,1);
    t.diagnostic('C3 seeded model seed='+seed+' reads='+steps.filter(s=>s.length>1).length+' trims='+steps.filter(s=>s.length===1).length+' cold='+m.eventRereads+' hits='+m.eventCacheHits+' sizes='+JSON.stringify([...sizes]));
  }finally{o.close();reset();}
});
