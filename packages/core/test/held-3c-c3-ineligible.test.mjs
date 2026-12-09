// MEM-01 3C commit C3, READINESS-01 3C-1 row N3 (RULINGS-07 Blind-8: ordinary and ineligible readers keep the head's stat
// schedule and eviction rule; feature off equals head). C3 changes the shared reader (s1/foundation.ts AuthenticatedEventReader)
// only behind its new options, which only the held backing passes. Rows: the shared reader without options keeps the head's
// rule exactly (a fresh identity at construction, one stat there and two per cold load, 1,024 entries LRU, the 8 MiB rule that
// evicts before it tests the size, so a line of 8 MiB plus its LF empties the cache and is not kept), checked against a model of
// the head rule over a crafted history; every ineligible route keeps the spool backing, one reader per append, the head's
// limits and the same metric keys (no new counters on the spool backing). The differential against the head class: each row
// prints its observations as one diagnostic line ("N3C3 <row> <json>"), and this file runs on the parent tree (6a631a11) too;
// the two runs' lines are compared byte for byte in the receipts. These are parity rows: they pass on both trees.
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
import {EVENT_TYPE_CODES} from '../src/types.ts';
import {IndexedEventBacking} from '../src/indexed-event-backing.ts';
import {applyEvent} from '../src/replay.ts';
import {openSessionLoadedReplay} from '../src/session-loaded-replay.ts';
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

/** The head's rule (s1/foundation.ts at 6a631a11) as a model: evict the least recently used entry while the entry cap is
 * reached or the bytes would pass LINE_LIMIT, then keep the line only if it is at most LINE_LIMIT bytes. */
function headModel(lengths,reads,entryCap=1024){
  const cache=new Map();let bytes=0;
  return reads.map(p=>{
    if(cache.has(p)){cache.delete(p);cache.set(p,lengths[p]);return ['hit',cache.size,bytes];}
    const n=lengths[p];
    while(cache.size>=entryCap||bytes+n>LINE_LIMIT){const first=cache.entries().next().value;if(first===undefined)break;cache.delete(first[0]);bytes-=first[1];}
    if(n<=LINE_LIMIT){cache.set(p,n);bytes+=n;}
    return ['cold',cache.size,bytes];
  });
}
const ZERO='0x'+'0'.repeat(64);

test('N3 the shared reader without options keeps the head\'s rule: a fresh identity and one stat at construction, two stats per cold load and none per hit, 1,024 entries LRU, and the 8 MiB rule (a line of 8 MiB plus LF empties the cache and is not kept; one of exactly 8 MiB is kept alone)',t=>{
  reset();const base=fixture('budget-set-v2'),n=1030,events=Array.from({length:n},(_,p)=>({...base[p%base.length],id:base[p%base.length].id+':n3c3:'+p}));
  const over=1026,exact=1027,file=paddedFile(events,new Map([[over,LINE_LIMIT+1],[exact,LINE_LIMIT]])),ranges=lineRanges(file),lengths=ranges.map(([a,b])=>b-a);
  assert.deepEqual([lengths[over],lengths[exact]],[LINE_LIMIT+1,LINE_LIMIT],'precondition');
  const table=new SegmentedPositionTable();let previous=null;
  events.forEach((event,p)=>{const hash=recordHash(previous,event,p);previous=hash;table.append({recordHash:hash,offset:ranges[p][0],typeCode:EVENT_TYPE_CODES.get(event.type),timestamp:event.timestamp,eventLeaf:ZERO,id:event.id});});
  const fd=fs.openSync(file,'r'),size=fs.fstatSync(fd).size;heldFd=fd;
  try{
    heldStats=0;const reader=new AuthenticatedEventReader(fd,table,FORMAT2,parseLine,size);const constructionStats=heldStats;
    const reads=[...Array.from({length:1024},(_,p)=>p),0,1024,1,2,over,over,0,exact,exact,0,1025];
    const steps=reads.map(p=>{const cold=reader.eventRereads;heldStats=0;const event=reader.get(p);assert.equal(event.id,events[p].id);return [reader.eventRereads-cold===1?'cold':'hit',reader.cachedEvents,reader.cachedLineBytes,heldStats];});
    assert.equal(constructionStats,1,'one stat at construction (a fresh identity)');
    assert.deepEqual(steps.map(([k,e,b])=>[k,e,b]),headModel(lengths,reads),'every read and the cache after it, as the head rule');
    assert.deepEqual(steps.map(([k,,,s])=>[k,s]).filter(([k,s])=>!(k==='cold'&&s===2)&&!(k==='hit'&&s===0)),[],'two stats per cold load, none per hit');
    assert.deepEqual(steps.slice(1024).map(([k,e])=>[k,e]),[['hit',1024],['cold',1024],['cold',1024],['cold',1024],['cold',0],['cold',0],['cold',1],['cold',1],['hit',1],['cold',1],['cold',2]]);
    t.diagnostic('N3C3 shared reader '+JSON.stringify({constructionStats,steps,eventRereads:reader.eventRereads,cachedEvents:reader.cachedEvents,cachedLineBytes:reader.cachedLineBytes}));
  }finally{fs.closeSync(fd);reset();}
});

const SPOOL_KEYS=['pendingCanonicalLeafBytes','committedEvents','provisionalEvents','eventRereads','cachedEvents','cachedLineBytes','cachedEventsPeak','cachedLineBytesPeak','positionAllocatedBytes','positionRowAllocatedBytes','spoolBytes','appends','readerEpochs','residentWholePayloadArray'];
/** Every event read back twice in one owner read through the spool reader: the cold loads and hits, and the metrics. */
function spoolReadBack(backing,withRead,state,count){
  return withRead(()=>{const kinds=[];for(const pass of [0,1])for(let p=0;p<count;p++){const before=backing.metrics().eventRereads;void state().events[p];kinds.push(backing.metrics().eventRereads-before===1?'cold':'hit');}return kinds;});
}
for(const [route,make] of [
  ['held driver, no private bit (stage-3A ledger)',file=>open(file,{eligible:false})],
  ['held driver, private bit on an option-off ledger',file=>open(file,{ledger:()=>new OwnerMemoryLedger()})],
])test('N3 '+route+' after C3: the spool backing, one reader per append, the head\'s limits and cache, the same metric keys',t=>{
  reset();const events=fixture('budget-set-v2'),file=historyFile(events);
  const readers=new Set();hooks={'reader.publishProvisional'(o,a){readers.add(this);return o.apply(this,a);}};
  let o;try{o=make(file);}finally{hooks={};}
  try{
    assert.equal(o.backing.constructor,IndexedEventBacking,route+': the spool backing class');
    const m=o.backing.metrics();
    assert.deepEqual(Object.keys(m),SPOOL_KEYS,'the spool backing\'s metric keys, as before');
    assert.deepEqual({readerEpochs:m.readerEpochs,appends:m.appends,readers:readers.size,limit:o.backing.cacheEntryLimit},{readerEpochs:events.length,appends:events.length,readers:events.length,limit:1024});
    heldFd=o.fd;heldReads=[];
    const kinds=spoolReadBack(o.backing,o.r.withRead,()=>o.r.state,events.length);
    assert.deepEqual(kinds,[...Array(events.length).fill('cold'),...Array(events.length).fill('hit')],'1,024 entries and 8 MiB hold every line: the second pass is all hits');
    assert.equal(heldReads.length,0,'read back from the spool, never from the held history');
    const after=o.backing.metrics();
    assert.ok(after.cachedEventsPeak<=1024&&after.cachedLineBytesPeak<=LINE_LIMIT);
    t.diagnostic('N3C3 '+route+' '+JSON.stringify({metrics:m,kinds:kinds.join('').length,after}));
  }finally{o.close();reset();}
});

// MR-145 (f20, the D7 reversal for library owners): with no ledger given the held driver builds a stage-3A ledger, so the
// private bit takes effect: this route, an N3 spool row until f20, is now the eligible route (the held backing), with the
// same metric keys and metrics as the private bit on a caller's stage-3A ledger.
test('N3 (MR-145) held driver, private bit, no ledger given after C3: the eligible route (the held backing), as on a stage-3A ledger',t=>{
  reset();const events=fixture('budget-set-v2'),file=historyFile(events);
  let o,reference;
  try{
    o=open(file,{ledger:()=>undefined});
    assert.equal(o.backing.constructor,HeldEventBacking,'the held backing class');
    const opened=o.backing.metrics();
    const back=o.r.withRead(()=>Array.from({length:events.length},(_,p)=>canonicalEncode(o.r.state.events[p])));
    assert.deepEqual(back,events.map(e=>canonicalEncode(e)));
    reference=open(file);
    assert.equal(reference.backing.constructor,HeldEventBacking,'precondition: the stage-3A reference is the eligible route');
    assert.deepEqual(Object.keys(opened),Object.keys(reference.backing.metrics()),'the eligible route\'s metric keys');
    assert.deepEqual(opened,reference.backing.metrics(),'after the replay, the same metrics as the private bit on a stage-3A ledger');
    t.diagnostic('N3C3 no ledger given (MR-145) '+JSON.stringify({metrics:opened,after:o.backing.metrics()}));
  }finally{try{o?.close();}finally{try{reference?.close();}finally{reset();}}}
});

test('N3 a session (session-loaded-replay) and its later write after C3: the spool backing, one reader per append, the same metric keys',t=>{
  reset();const events=fixture('budget-set-v2'),file=historyFile(events.slice(0,-1)),fd=fs.openSync(file,'r');
  let opened;try{opened=openSessionLoadedReplay(fd,{storeOptions:{tempParent:temp()}});}finally{fs.closeSync(fd);}
  assert.equal(opened.kind,'SESSION');const session=opened.replay;
  try{
    const m=session.withMutation(s=>{const result=applyEvent(s,events.at(-1));assert.equal(result.ok,true,result.reason);return entityRuntime(s).eventPayloads.metrics();});
    assert.deepEqual(Object.keys(m),SPOOL_KEYS);
    assert.deepEqual({readerEpochs:m.readerEpochs,appends:m.appends},{readerEpochs:events.length,appends:events.length});
    t.diagnostic('N3C3 session '+JSON.stringify(m));
  }finally{session.close();}
});
