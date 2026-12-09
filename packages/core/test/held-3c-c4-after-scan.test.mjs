// MEM-01 3C commit C4 (PSEUDOCODE-06 C1 stableHeld(), C3's cold load; RULINGS-07 F4; TESTS-06 3C: "The descriptor identity
// seam can vary one stat field independently from a named line's bytes", C1, C2 and C3): the held-descriptor seam keys of
// test/support/seams-live.mjs (statField, statThrow, shortRead, zeroRead, readThrow, lineBytes, on the named descriptor only)
// AFTER the scan, at a cold load and at a hit, in an owner read of the completed replay. Each refusal is the head's code and
// text (s1/foundation.ts: HISTORY_CONFLICT "history changed during run" {reason: CHANGED_DURING_RUN}, with the position only
// inside the cold load; READ_UNAVAILABLE "cannot read history" with no detail), it is the held backing's saved F4 source
// failure, and the owner read throws it on exit even when its operation caught it. stableHeld() comes first, on a hit too: a
// hit makes no positional read, so the read keys never fire there and the cached event is served.
// The faults come only from the seam keys (no node:fs or method patching here; the backing's offer and commit are observed).
// Contrast (the parent, 66cda781, this file copied into a parent tree): #test-seams has no held-descriptor keys, so every row
// stops at its first arming ("seam key unknown").
import test, {after} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import * as seams from '#test-seams';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {recordHash} from '../src/hash.ts';
import {canonicalEncode} from '../src/canonical.ts';
import {STORE_LINE_VERSIONS} from '../src/store.ts';
import * as driver from '../src/replay-held-combined-owner.ts';
import {HeldEventBacking} from '../src/held-event-backing.ts';
import {entityRuntime} from '../src/entity-runtime.ts';
import {tracked} from './support/tmp.mjs';
const HELD=driver.HELD_EVENT_SOURCE;
const here=path.dirname(fileURLToPath(import.meta.url)),root=path.resolve(here,'../../..');
const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'held-3c-c4-')));
const fixture=name=>JSON.parse(fs.readFileSync(path.join(root,'conformance/v2-regenerated/histories',name+'.json'),'utf8'));
/** A format-2 history file of these events (a valid record chain), each line written by serialize(row, position). */
function historyFile(events,serialize=row=>JSON.stringify(row)){
  let previousHash=null;const file=path.join(temp(),'history.jsonl');
  fs.writeFileSync(file,events.map((event,position)=>{const next=recordHash(previousHash,event,position);const row={version:STORE_LINE_VERSIONS['irontrellis-event/2'],previousHash,event,recordHash:next};previousHash=next;return serialize(row,position);}).join('\n')+'\n');
  return file;
}
/** Each line's byte range in the file: [start, end) with the LF inside. */
function lineRanges(file){const bytes=fs.readFileSync(file),out=[];let start=0;for(let i=0;i<bytes.length;i++)if(bytes[i]===10){out.push([start,i+1]);start=i+1;}return out;}
const tuple=error=>error===undefined?undefined:{name:error.name,code:error.code,message:error.message,detail:error.detail===undefined?undefined:{...error.detail}};
const described=error=>error===undefined?'no refusal':error?.code+' '+error?.message+(error?.detail?.position===undefined?'':' at '+error.detail.position);
/** The head's refusals of the held history (s1/foundation.ts changed() and unavailable()). */
const HC=position=>({name:'EngineError',code:'HISTORY_CONFLICT',message:'history changed during run',detail:position===undefined?{reason:'CHANGED_DURING_RUN'}:{reason:'CHANGED_DURING_RUN',position}});
const HU={name:'EngineError',code:'READ_UNAVAILABLE',message:'cannot read history',detail:undefined};
// The held-descriptor seam keys (MEM-01 3C C4, test/support/seams-live.mjs). On the parent (66cda781) #test-seams has none of
// them, so every row stops at its first arming with this message.
const UNKNOWN='seam key unknown: #test-seams has no setHeldDescriptorSeamsForTests (the held-descriptor seam keys, MEM-01 3C C4)';
const arm=values=>{if(typeof seams.setHeldDescriptorSeamsForTests!=='function')throw new Error(UNKNOWN);seams.setHeldDescriptorSeamsForTests(values);};
const disarm=()=>{if(typeof seams.setHeldDescriptorSeamsForTests==='function')seams.setHeldDescriptorSeamsForTests(undefined);};
const known=()=>{if(seams.heldDescriptorTrace===undefined)throw new Error(UNKNOWN);};
const traceOps=()=>{known();return seams.heldDescriptorTrace.map(c=>c.op);};
// Observation only (no behavior change): the held backing of the latest replay, the position it was last offered, an optional
// per-offer callback (a row's own reads during the scan), and its commits.
const P=HeldEventBacking.prototype,OFFER=P.offer,COMMIT=P.commit;
let observed,offered=-1,onOffer,commits=0;
P.offer=function(...args){observed=this;offered=args[0];onOffer?.call(this,args[0]);return OFFER.apply(this,args);};
P.commit=function(...args){const out=COMMIT.apply(this,args);commits++;return out;};
after(()=>{P.offer=OFFER;P.commit=COMMIT;disarm();});
const reset=()=>{disarm();observed=undefined;offered=-1;onOffer=undefined;commits=0;};
/** The held driver on the eligible route (the private bit on a stage-3A ledger) over an open descriptor. */
const replayHeld=(fd,{plannedRoots=[],storeOptions={}}={})=>driver.replayHeldWithCombinedOwner(fd,{memoryLedger:new OwnerMemoryLedger({stage3A:true}),plannedRoots,storeOptions:{tempParent:temp(),...storeOptions},[HELD]:true});
/** Opens the file and replays it. before(fd) runs first (a row arms its keys there); the replay's error is returned, not thrown.
 * close() closes the owner and the descriptor. */
function open(file,{before,...options}={}){
  const fd=fs.openSync(file,'r');let r,error;
  try{before?.(fd);r=replayHeld(fd,options);}catch(e){error=e;}
  // A row's arming (in before() or during the replay) on a tree without the seam keys stops the row, with that message.
  if(/^seam key unknown: /.test(error?.message??'')){try{r?.recordView?.close();}finally{fs.closeSync(fd);}throw error;}
  return {fd,r,error,backing:r===undefined?observed:entityRuntime(r.state)?.eventPayloads,close(){try{r?.recordView?.close();}finally{fs.closeSync(fd);}}};
}

/** Reads p through the backing and says whether it was a cold load (a positional read of the held line) or a hit. */
function readKind(backing,p){const before=backing.metrics(),value=backing.get(p),after=backing.metrics();assert.ok(value!==undefined,'position '+p+' is readable');
  return after.eventRereads===before.eventRereads+1?'cold':after.eventCacheHits===before.eventCacheHits+1?'hit':'?';}
/** One owner read of the completed replay: pre() first (a row caches an event there), then the keys are armed on the held
 * descriptor and read() runs. Returns what read() returned or threw, the held calls and fires after arming, the backing's
 * metrics before and after read(), and what the owner read threw on its exit (F4: the saved failure). */
function readWith(o,{pre,keys,read}){
  let inside,value,ops,trace,counts,before,after,exit;
  try{o.r.withRead(()=>{
    pre?.();before=o.backing.metrics();
    arm({fd:o.fd,...keys});
    try{value=read();}catch(e){inside=e;}
    after=o.backing.metrics();ops=traceOps();trace=seams.heldDescriptorTrace.map(c=>({...c}));counts={...seams.heldDescriptorFired};disarm();
    return 'returned';
  });}catch(e){if(e?.message===UNKNOWN)throw e;exit=e;}
  return {inside,value,ops,trace,counts,before,after,exit};
}
/** A refusal at the held source: the head's tuple, the saved F4 failure, and the owner read's exit throws the same object. */
function refused(o,s,expected,label){
  assert.deepEqual(tuple(s.inside),expected,label+': got '+described(s.inside));
  assert.equal(o.backing.sourceFailure?.value,s.inside,label+': kept as the saved source failure');
  assert.equal(s.exit,s.inside,label+': the owner read throws that failure on its exit although its operation returned (F4)');
}
const FIELDS=['dev','ino','size','mode','uid','gid','nlink','mtimeNs','ctimeNs'];

test('C4 the held-descriptor seam: its keys act on the named descriptor only (another descriptor of the same file is untouched); disarmed, node:fs is put back; unknown or malformed keys are refused; armed with only the descriptor it traces, and the replay is the healthy one',()=>{
  reset();const events=fixture('budget-set-v2'),file=historyFile(events),[a]=lineRanges(file)[4];
  const fd=fs.openSync(file,'r'),other=fs.openSync(file,'r'),realFstat=fs.fstatSync,realRead=fs.readSync;
  try{
    arm({fd,statField:{field:'ino'},lineBytes:{at:a,xor:1}});
    assert.notEqual(fs.fstatSync,realFstat,'node:fs fstatSync is wrapped while a key is set');
    assert.equal(fs.fstatSync(fd,{bigint:true}).ino,realFstat(other,{bigint:true}).ino+1n,'the named descriptor reads its ino one more');
    assert.equal(fs.fstatSync(other,{bigint:true}).ino,realFstat(fd,{bigint:true}).ino,'another descriptor of the same file reads the real ino');
    const mine=Buffer.alloc(4),theirs=Buffer.alloc(4);fs.readSync(fd,mine,0,4,a);fs.readSync(other,theirs,0,4,a);
    assert.equal(mine[0],theirs[0]^1,'the named descriptor reads the changed byte, the other the file');
    assert.deepEqual(traceOps(),['fstat','read'],'only the calls on the named descriptor are traced');
    assert.deepEqual({...seams.heldDescriptorFired},{statField:1,lineBytes:1});
    disarm();
    assert.equal(fs.fstatSync,realFstat,'disarmed: fstatSync is node:fs\'s own again');assert.equal(fs.readSync,realRead,'and readSync');
    for(const [bad,why] of [[{},'no descriptor'],[{fd:-1},'a negative descriptor'],[{fd,nope:{}},'an unknown key'],[{fd,shortRead:{count:0}},'a zero short count'],
      [{fd,lineBytes:{at:a,xor:0}},'a zero xor'],[{fd,statField:{}},'no field'],[{fd,readThrow:{when:1}},'a when that is not a function']])
      assert.throws(()=>arm(bad),/held-descriptor seam/,why);
    assert.equal(fs.fstatSync,realFstat,'a refused arming wraps nothing');
  }finally{reset();fs.closeSync(fd);fs.closeSync(other);}
  let ops;const healthy=open(file),traced=open(file,{before:fd=>arm({fd})});ops=traceOps();reset();
  try{
    assert.equal(healthy.error,undefined);assert.equal(traced.error,undefined,'got '+described(traced.error));
    assert.ok(ops.filter(op=>op==='fstat').length>events.length&&ops.includes('read'),'the scan\'s held stats and reads were traced: '+ops.length);
    const view=o=>o.r.withRead(()=>JSON.stringify({head:o.r.state.head,root:o.r.state.stateRoots[events.length-1],hashes:o.r.state.eventHistoryHashes.length,metrics:o.backing.metrics()}));
    assert.equal(view(traced),view(healthy),'tracing changes nothing');
  }finally{reset();healthy.close();traced.close();}
});

test('C4 statField after the scan, at a cold load: each identity field changed alone (the other eight and the bytes unchanged) is "history changed during run" with no position at stableHeld(), before any held read; the saved F4 failure, thrown again by the owner read on exit',()=>{
  reset();const events=fixture('budget-set-v2'),k=4,file=historyFile(events);
  for(const field of FIELDS){
    const o=open(file);
    try{
      assert.equal(o.error,undefined);
      const s=readWith(o,{keys:{statField:{field}},read:()=>o.r.state.events[k]});
      refused(o,s,HC(),field);
      assert.deepEqual(s.ops,['fstat'],field+': one held stat (stableHeld), no held read');
      assert.deepEqual(s.counts,{statField:1},field);
    }finally{reset();o.close();}
  }
});

test('C4 statField after the scan, at a hit: stableHeld() runs before a cached event is served, so a changed field refuses it (HC, no position) with no held read; the saved F4 failure',()=>{
  reset();const events=fixture('budget-set-v2'),j=9,file=historyFile(events),o=open(file);
  try{
    const kinds=[];
    const s=readWith(o,{pre:()=>{kinds.push(readKind(o.backing,j),readKind(o.backing,j));},keys:{statField:{field:'mtimeNs'}},read:()=>o.r.state.events[j]});
    assert.deepEqual(kinds,['cold','hit'],'precondition: '+j+' is cached');
    refused(o,s,HC(),'hit');
    assert.deepEqual(s.ops,['fstat'],'one held stat, no held read');
    assert.equal(s.after.eventCacheHits,s.before.eventCacheHits,'the cached entry is not served');
  }finally{reset();o.close();}
});

test('C4 statField inside a cold load: changed at the reader\'s own identity check before the positional read, or at its check after the read, the cold load is refused at that position (HISTORY_CONFLICT at k); nothing is cached; the saved F4 failure',()=>{
  reset();const events=fixture('budget-set-v2'),k=4,file=historyFile(events);
  for(const [label,seq,ops,reads] of [['before the read',2,['fstat','fstat'],0],['after the read',4,['fstat','fstat','read','fstat'],1]]){
    const o=open(file);
    try{
      const s=readWith(o,{keys:{statField:{field:'ctimeNs',when:c=>c.seq===seq}},read:()=>o.r.state.events[k]});
      refused(o,s,HC(k),label);
      assert.deepEqual(s.ops,ops,label);
      assert.equal(s.after.eventRereads-s.before.eventRereads,reads,label+': positional reads of the line');
      assert.deepEqual([s.after.cachedEvents,s.after.cachedLineBytes],[s.before.cachedEvents,s.before.cachedLineBytes],label+': nothing admitted');
    }finally{reset();o.close();}
  }
});

test('C4 statThrow after the scan: a stat failure of the held descriptor is "cannot read history" (READ_UNAVAILABLE, no detail) at stableHeld() of a cold load and of a hit, and at the cold load\'s own checks before and after the read; each is the saved F4 failure',()=>{
  reset();const events=fixture('budget-set-v2'),k=4,j=9,file=historyFile(events);
  for(const [label,p,hit,seq,ops] of [['cold load, stableHeld',k,false,1,['fstat']],['cold load, before the read',k,false,2,['fstat','fstat']],
    ['cold load, after the read',k,false,4,['fstat','fstat','read','fstat']],['hit, stableHeld',j,true,1,['fstat']]]){
    const o=open(file);
    try{
      const kinds=[];
      const s=readWith(o,{pre:hit?()=>{kinds.push(readKind(o.backing,p),readKind(o.backing,p));}:undefined,keys:{statThrow:{when:c=>c.seq===seq}},read:()=>o.r.state.events[p]});
      if(hit)assert.deepEqual(kinds,['cold','hit'],'precondition: '+p+' is cached');
      refused(o,s,HU,label);
      assert.deepEqual(s.ops,ops,label);
      assert.deepEqual([s.after.cachedEvents,s.after.eventCacheHits],[s.before.cachedEvents,s.before.eventCacheHits],label+': nothing admitted or served');
    }finally{reset();o.close();}
  }
});

test('C4 shortRead after the scan: a positive short count at a cold load is read on to the line\'s end (one cold load, the event unchanged, then cached and served as a hit), one byte per read too; at a hit no read is made',()=>{
  reset();const events=fixture('budget-set-v2'),k=4,file=historyFile(events),[a,b]=lineRanges(file)[k],want=canonicalEncode(events[k]);
  for(const [label,shortRead,reads] of [['the first read short, then normal',{count:100,when:c=>c.seq===3},[[a,100],[a+100,b-a-100]]],['every read one byte',{count:1},Array.from({length:b-a},(_,i)=>[a+i,1])]]){
    const o=open(file);
    try{
      const s=readWith(o,{keys:{shortRead},read:()=>({value:canonicalEncode(o.r.state.events[k]),again:readKind(o.backing,k)})});
      assert.equal(s.inside,undefined,label+': got '+described(s.inside));assert.equal(s.exit,undefined,label);
      assert.equal(s.value.value,want,label+': the event as the fixture');
      assert.equal(s.value.again,'hit',label+': then cached');
      assert.deepEqual(s.trace.filter(c=>c.op==='read').map(c=>[c.position,c.count]),reads,label+': the reads and their counts');
      assert.equal(s.after.eventRereads-s.before.eventRereads,1,label+': one cold load');
      assert.equal(o.backing.sourceFailure,undefined);
    }finally{reset();o.close();}
  }
  const o=open(file);
  try{
    const s=readWith(o,{pre:()=>{readKind(o.backing,k);},keys:{shortRead:{count:1}},read:()=>canonicalEncode(o.r.state.events[k])});
    assert.equal(s.value,want);assert.deepEqual(s.ops,['fstat'],'at a hit: stableHeld only, no held read');assert.deepEqual(s.counts,{});
  }finally{reset();o.close();}
});

test('C4 zeroRead after the scan: a premature end at a cold load is "history changed during run" at that position (HC at k), also after a positive short count; nothing is cached; the saved F4 failure; at a hit no read is made',()=>{
  reset();const events=fixture('budget-set-v2'),k=4,file=historyFile(events),want=canonicalEncode(events[k]);
  for(const [label,keys,ops] of [['the first read',{zeroRead:{}},['fstat','fstat','read']],['after a positive short read',{shortRead:{count:50,when:c=>c.seq===3},zeroRead:{when:c=>c.seq===4}},['fstat','fstat','read','read']]]){
    const o=open(file);
    try{
      const s=readWith(o,{keys,read:()=>o.r.state.events[k]});
      refused(o,s,HC(k),label);
      assert.deepEqual(s.ops,ops,label);
      assert.deepEqual([s.after.cachedEvents,s.after.eventRereads],[s.before.cachedEvents,s.before.eventRereads],label+': no cold load counted, nothing admitted');
    }finally{reset();o.close();}
  }
  const o=open(file);
  try{
    const s=readWith(o,{pre:()=>{readKind(o.backing,k);},keys:{zeroRead:{}},read:()=>canonicalEncode(o.r.state.events[k])});
    assert.equal(s.value,want);assert.deepEqual(s.ops,['fstat'],'at a hit: no held read');assert.deepEqual(s.counts,{});
  }finally{reset();o.close();}
});

test('C4 readThrow after the scan: a thrown positional read is "cannot read history" (READ_UNAVAILABLE, no detail) at a cold load, also after a positive short count; the saved F4 failure; at a hit no read is made',()=>{
  reset();const events=fixture('budget-set-v2'),k=4,file=historyFile(events),want=canonicalEncode(events[k]);
  for(const [label,keys,ops] of [['the first read',{readThrow:{}},['fstat','fstat','read']],['after a positive short read',{shortRead:{count:50,when:c=>c.seq===3},readThrow:{when:c=>c.seq===4}},['fstat','fstat','read','read']]]){
    const o=open(file);
    try{
      const s=readWith(o,{keys,read:()=>o.r.state.events[k]});
      refused(o,s,HU,label);
      assert.deepEqual(s.ops,ops,label);
      assert.equal(s.after.cachedEvents,s.before.cachedEvents,label+': nothing admitted');
    }finally{reset();o.close();}
  }
  const o=open(file);
  try{
    const s=readWith(o,{pre:()=>{readKind(o.backing,k);},keys:{readThrow:{}},read:()=>canonicalEncode(o.r.state.events[k])});
    assert.equal(s.value,want);assert.deepEqual(s.ops,['fstat'],'at a hit: no held read');assert.deepEqual(s.counts,{});
  }finally{reset();o.close();}
});

test('C4 lineBytes after the scan: one byte of the line changed at its cold load (the stat fields unchanged) is HC at k, the saved F4 failure; a byte changed only in a cached line is not read: that line is served as a hit and another line\'s cold load passes',()=>{
  reset();const events=fixture('budget-set-v2'),k=4,j=9,file=historyFile(events),ranges=lineRanges(file),mid=p=>ranges[p][0]+Math.floor((ranges[p][1]-ranges[p][0])/2);
  let o=open(file);
  try{
    const s=readWith(o,{keys:{lineBytes:{at:mid(k),xor:1}},read:()=>o.r.state.events[k]});
    refused(o,s,HC(k),'the changed line');
    assert.deepEqual(s.ops,['fstat','fstat','read']);assert.deepEqual(s.counts,{lineBytes:1});
    assert.equal(s.after.cachedEvents,s.before.cachedEvents,'nothing admitted');
  }finally{reset();o.close();}
  o=open(file);
  try{
    const kinds=[];
    const s=readWith(o,{pre:()=>{kinds.push(readKind(o.backing,j),readKind(o.backing,j));},keys:{lineBytes:{at:mid(j),xor:1}},
      read:()=>({k:canonicalEncode(o.r.state.events[k]),j:canonicalEncode(o.r.state.events[j])})});
    assert.deepEqual(kinds,['cold','hit']);
    assert.equal(s.inside,undefined,'got '+described(s.inside));assert.equal(s.exit,undefined);
    assert.deepEqual(s.value,{k:canonicalEncode(events[k]),j:canonicalEncode(events[j])},'both events as the fixture');
    assert.deepEqual(s.ops,['fstat','fstat','read','fstat','fstat'],'the cold load of '+k+', then the hit of '+j+' (stableHeld only)');
    assert.deepEqual(s.counts,{},'the changed byte of '+j+' is never read');
    assert.equal(o.backing.sourceFailure,undefined);
  }finally{reset();o.close();}
});
