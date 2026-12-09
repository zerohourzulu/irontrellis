// MEM-01 3C commit C3 (PSEUDOCODE-06 C2 "one held reader" and C3; RULINGS-07 Blind-4, Blind-8, F4; READINESS-01 3C-1; the 3C
// plan row C3 and its correction): the held driver's eligible event backing keeps ONE authenticated reader for the owner's
// whole run, built with the backing and bound to the scan's own entry identity (no stat of its own), so its decoded-event cache
// lasts across events. Rows here: one reader (readerEpochs 1 after N appends; the spool route keeps one per append); the read
// boundary on that one reader across append, commit and discard; the cache across events (a later epoch's second read of an
// earlier event is a hit, no cold load); no admission from append, commit or the provisional event (after commit the first read
// of that event is a cold load); no admission after a failed check (a corrupted held line, a moved identity after the read:
// refused, the saved F4 failure, nothing cached); stableHeld() before a hit (a changed held identity refuses the cached entry);
// trimReadCache() at a completed owner read. Faults are made by wrapping methods of the classes under test and node:fs's own
// fstatSync/readSync for the held descriptor only (no seam key: C4 adds them).
// Contrast (the parent, 6a631a11, this file copied into a parent tree): the backing builds a new reader at every append with an
// empty cache, so the one-reader, boundary-on-one-reader and cross-event rows fail on their own assertions; the admission,
// failed-check, stableHeld and trim rows are head parity and pass on both.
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

test('C3 one reader for the run: the eligible route builds one reader (readerEpochs 1 after N appends) that takes no stat of its own, and every append, commit and read uses it; the spool route keeps one reader per append',()=>{
  const events=fixture('budget-set-v2'),file=historyFile(events);
  reset();const readers=new Set(),statsPerAppend=[];
  hooks={
    append(o,a){const before=heldStats;const n=o.apply(this,a);statsPerAppend.push(heldStats-before);return n;},
    'reader.setReadBoundary'(o,a){readers.add(this);return o.apply(this,a);},
    'reader.publishProvisional'(o,a){readers.add(this);return o.apply(this,a);},
    'reader.commitProvisional'(o,a){readers.add(this);return o.apply(this,a);},
    'reader.get'(o,a){readers.add(this);return o.apply(this,a);},
  };
  let on;try{on=open(file);}finally{hooks={};}
  try{
    assert.equal(on.backing.constructor.name,'HeldEventBacking');
    const m=on.backing.metrics();
    assert.deepEqual({appends:m.appends,committed:m.committedEvents,readerEpochs:m.readerEpochs},{appends:events.length,committed:events.length,readerEpochs:1},'one reader for the run: got readerEpochs '+m.readerEpochs);
    assert.equal(readers.size,1,'every boundary, provisional row and commit of the replay is on one reader: got '+readers.size+' readers');
    assert.deepEqual([...new Set(statsPerAppend)],[1],'each append stats the held descriptor once (stableHeld); the reader takes no stat of its own at construction');
    hooks={'reader.get'(o,a){readers.add(this);return o.apply(this,a);}};
    try{on.r.withRead(()=>{for(let p=0;p<events.length;p++)void on.r.state.events[p];});}finally{hooks={};}
    assert.equal(readers.size,1,'the owner reads after the replay use the same reader');
    assert.equal(on.backing.metrics().readerEpochs,1);
  }finally{on.close();reset();}
  const spool=new Set();hooks={'reader.publishProvisional'(o,a){spool.add(this);return o.apply(this,a);}};
  let off;try{off=open(file,{eligible:false});}finally{reset();}
  try{
    assert.equal(off.backing.constructor.name,'IndexedEventBacking');
    assert.equal(off.backing.metrics().readerEpochs,events.length,'the spool route: one reader epoch per append, as before');
    assert.equal(spool.size,events.length,'the spool route: a new reader at every append, as before');
  }finally{off.close();}
});

test('C3 the read boundary on the one reader: append sets it to the line\'s start, commit to its end, a discard of a provisional event back to the committed end; all on the same reader, and the committed line reads back cold after the discard',()=>{
  const events=fixture('budget-set-v2'),k=7,file=historyFile(events),ranges=lineRanges(file);
  reset();const ids=new Map(),id=r=>{if(!ids.has(r))ids.set(r,ids.size);return ids.get(r);},trace=[];let afterDiscard;
  hooks={
    registerHash(o,a){if(this.table.length!==k)return o.apply(this,a);const h=a[0];return o.call(this,h.slice(0,-1)+(h.endsWith('0')?'1':'0'));},
    discard(o,a){o.apply(this,a);if(afterDiscard===undefined&&this.table.length===k){
      this.trimReadCache();const before=this.metrics().eventRereads,event=this.get(k-1);
      afterDiscard={provisional:this.hasProvisional,length:this.length,cold:this.metrics().eventRereads-before,same:canonicalEncode(event)===canonicalEncode(events[k-1])};}},
    'reader.setReadBoundary'(o,a){trace.push(['boundary',id(this),a[0]]);return o.apply(this,a);},
    'reader.publishProvisional'(o,a){trace.push(['provisional',id(this),this.table.length,a[1].offset]);return o.apply(this,a);},
    'reader.commitProvisional'(o,a){const p=o.apply(this,a);trace.push(['commit',id(this),p]);return p;},
    'reader.discardProvisional'(o,a){trace.push(['discard',id(this),this.table.length]);return o.apply(this,a);},
  };
  let error;try{error=failure(file);}finally{reset();}
  assert.deepEqual(outcome(()=>{throw error;}),FA,'the flipped registerHash at '+k+' is FACTS_UNAVAILABLE: got '+described(error));
  const expected=[];
  for(let p=0;p<k;p++){const [a,b]=ranges[p];expected.push(['boundary',0,a],['provisional',0,p,a],['commit',0,p],['boundary',0,b]);}
  const [a]=ranges[k];expected.push(['boundary',0,a],['provisional',0,k,a],['boundary',0,a],['discard',0,k]);
  assert.deepEqual(trace,expected,'every boundary move, provisional row, commit and discard on reader 0, the one reader of the run');
  assert.deepEqual(afterDiscard,{provisional:false,length:k,cold:1,same:true},'after the discard: no provisional event, and the committed line k-1 reads back cold to the committed end');
});

test('C3 the cache lasts across events: an earlier event read in one epoch is a hit in each later epoch (no cold load, no held read), until it is evicted or trimmed',()=>{
  const events=fixture('budget-set-v2'),j=3,k=100,file=historyFile(events),[ja,jb]=lineRanges(file)[j];
  reset();const rows=[];
  hooks={offer(o,a){
    if(a[0]>=k&&a[0]<k+5){heldReads=[];rows.push([a[0],readKind(this,j),heldReads.filter(([at,n])=>at===ja&&n===jb-ja).length]);}
    return o.apply(this,a);
  }};
  let o;try{o=open(file);}finally{reset();}
  try{
    assert.deepEqual(rows,[[k,'cold',1],[k+1,'hit',0],[k+2,'hit',0],[k+3,'hit',0],[k+4,'hit',0]],'event '+j+': one cold load at the offer of '+k+', then hits in the four later epochs');
    assert.ok(o.backing.metrics().eventCacheHits>=4,'the hits are counted (eventCacheHits)');
  }finally{o.close();}
});

test('C3 no admission from append, commit or the provisional event: they add no cache entry, and after commit the first read of that event is a cold load from its held line',()=>{
  const events=fixture('budget-set-v2'),file=historyFile(events),ranges=lineRanges(file),positions=[1,40,41,200];
  reset();const rows=[];let provisionalReads=0;
  hooks={
    offer(o,a){o.apply(this,a);if(positions.includes(a[0]))void this.get(a[0]-1);},
    append(o,a){const before=this.metrics().cachedEvents,n=o.apply(this,a);if(positions.includes(this.table.length))rows.push(['append',this.table.length,this.metrics().cachedEvents<=before]);return n;},
    'reader.get'(o,a){if(a[0]===this.table.length&&positions.includes(a[0]))provisionalReads++;return o.apply(this,a);},
    commit(o,a){
      const p=this.table.length;if(!positions.includes(p))return o.apply(this,a);
      const before=this.metrics().cachedEvents;o.apply(this,a);const added=this.metrics().cachedEvents-before;
      heldReads=[];const kind=readKind(this,p),[s,e]=ranges[p];
      rows.push(['commit',p,added,kind,heldReads.some(([at,n])=>at===s&&n===e-s),canonicalEncode(this.get(p))===canonicalEncode(events[p])]);
    },
  };
  let error;try{error=failure(file);}finally{reset();}
  assert.equal(error,undefined,'the replay completes: got '+described(error));
  assert.ok(provisionalReads>=positions.length,'the provisional events were read during their transitions');
  assert.deepEqual(rows,positions.flatMap(p=>[['append',p,true],['commit',p,0,'cold',true,true]]),'append and commit admit nothing; the first read after commit is a cold load of the held line');
});

test('C3 no admission after a failed check: a corrupted held line (HISTORY_CONFLICT at k) and a moved identity between the read and the after-check (HISTORY_CONFLICT at k) are refused, kept as the saved failure, and change nothing in the cache',()=>{
  const events=fixture('budget-set-v2'),k=20,file=historyFile(events),[a,b]=lineRanges(file)[k];
  for(const fault of ['corrupted line','identity after the read']){
    reset();const o=open(file);
    try{
      let seen,error;
      try{o.r.withRead(()=>{
        void o.r.state.events[10];void o.r.state.events[11];const before=cache(o.backing);
        if(fault==='corrupted line')readFault={at:a+Math.floor((b-a)/2),xor:1,when:()=>true};
        else{let n=0;fstatFault={when:()=>n++===2};}
        try{void o.r.state.events[k];}catch(e){seen={error:e,before,after:cache(o.backing)};}
        readFault=undefined;fstatFault=undefined;
        if(seen!==undefined)seen.later=outcome(()=>o.backing.get(10));
      });}catch(e){error=e;}
      assert.ok(seen!==undefined,fault+': the cold load of '+k+' is refused');
      assert.deepEqual(tuple(seen.error),{name:'EngineError',code:'HISTORY_CONFLICT',message:'history changed during run',detail:{reason:'CHANGED_DURING_RUN',position:k}},fault);
      assert.deepEqual(seen.after,{...seen.before,cold:seen.before.cold+1},fault+': one cold load made, no entry admitted or evicted');
      assert.equal(seen.before.entries,2);
      assert.equal(o.backing.sourceFailure?.value,seen.error,fault+': kept as the saved source failure');
      assert.deepEqual(seen.later,{name:'EngineError',code:'HISTORY_CONFLICT',reason:'CHANGED_DURING_RUN',position:k},fault+': a later read of a cached event throws the saved failure, not the cached value');
      assert.equal(error,seen.error,fault+': the owner read ends with the saved failure');
    }finally{reset();o.close();}
  }
});

test('C3 stableHeld() runs before a hit: a changed held identity refuses a cached entry (HISTORY_CONFLICT, no position, no held read), in one read scope and across epochs during the replay',()=>{
  const events=fixture('budget-set-v2'),j=5,file=historyFile(events);
  reset();const o=open(file);
  try{
    let rows;
    try{o.r.withRead(()=>{
      rows=[readKind(o.backing,j),readKind(o.backing,j)];
      fstatFault={when:()=>true};heldReads=[];
      rows.push(outcome(()=>o.backing.get(j)),heldReads.length);
    });}catch{}
    assert.deepEqual(rows,['cold','hit',{name:'EngineError',code:'HISTORY_CONFLICT',reason:'CHANGED_DURING_RUN',position:undefined},0]);
    assert.equal(o.backing.sourceFailure?.value?.code,'HISTORY_CONFLICT');
  }finally{reset();o.close();}
  const k=60;reset();let refused;
  hooks={offer(o,a){
    if(a[0]===k)readKind(this,j);
    if(a[0]===k+1){fstatFault={when:()=>true};heldReads=[];try{this.get(j);}catch(e){refused={error:e,reads:heldReads.length};}}
    return o.apply(this,a);
  }};
  let error;try{error=failure(file);}finally{reset();}
  assert.ok(refused!==undefined,'the cached event '+j+' is refused in the later epoch');
  assert.deepEqual(tuple(refused.error),{name:'EngineError',code:'HISTORY_CONFLICT',message:'history changed during run',detail:{reason:'CHANGED_DURING_RUN'}});
  assert.equal(refused.reads,0,'no held read: the identity check comes first');
  assert.equal(error,refused.error,'the replay ends with that saved failure: got '+described(error));
});

test('C3 trimReadCache() keeps its meaning: a completed owner read clears the cache (the next read is a cold load), also between events at a planned root; with a provisional event it is refused',()=>{
  const events=fixture('budget-set-v2'),j=9,file=historyFile(events);
  reset();const o=open(file);
  try{
    const first=o.r.withRead(()=>[readKind(o.backing,j),readKind(o.backing,j)]);
    const m=o.backing.metrics();
    assert.deepEqual(first,['cold','hit']);
    assert.deepEqual({entries:m.cachedEvents,bytes:m.cachedLineBytes},{entries:0,bytes:0},'cleared at the end of the owner read');
    assert.ok(m.cachedEventsPeak>=1&&m.cachedLineBytesPeak>0,'the peaks are kept');
    assert.equal(o.r.withRead(()=>readKind(o.backing,j)),'cold','the next owner read loads it cold again');
  }finally{o.close();}
  const k=50;reset();const rows=[];
  hooks={
    offer(o,a){if(a[0]===k||a[0]===k+1)rows.push([a[0],readKind(this,j)]);return o.apply(this,a);},
    commit(o,a){if(this.table.length===k)rows.push(['trim with a provisional event',outcome(()=>this.trimReadCache())]);return o.apply(this,a);},
  };
  let error;try{error=failure(file,{plannedRoots:[k]});}finally{reset();}
  assert.equal(error,undefined,'got '+described(error));
  assert.deepEqual(rows,[[k,'cold'],['trim with a provisional event',FA],[k+1,'cold']],'the planned root\'s owner read at '+k+' trims the cache, so the next epoch loads '+j+' cold');
});
