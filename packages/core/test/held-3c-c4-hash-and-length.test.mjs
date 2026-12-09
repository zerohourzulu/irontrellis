// MEM-01 3C commit C4: the two rows C2 could not write without seams.
// 1. LINE_TOO_LONG at the canonical line length (PSEUDOCODE-06 C2 append: L = formatTwoLineBytes(p, the installed hasher's
//    lastEventBytes), refused when L > LINE_LIMIT+1; TESTS-06 C5 "Scanner +1 and canonical append excess give INVALID_HISTORY
//    / LINE_TOO_LONG at k, F at their separately traced sites. At equal bound OK"). No real event reaches it: event data is
//    capped at 1 MiB (events.ts MAX_EVENT_DATA_BYTES, checked in replay), so the row raises the length the installed hasher
//    reports to the held backing's append (a view of the real hasher; its count and hashes are its own) and leaves the line,
//    the event and the scan as they are. The scanner's own raw limit (a held line of LINE_LIMIT bytes before its LF; +1) is the
//    other site. The held-descriptor seam's trace (seams-live.mjs, armed with the descriptor only) places each refusal: the
//    append site after the scanner read the whole line and append's stableHeld() stat; the scanner site inside its reads of
//    the line, before the line reaches the backing.
// 2. The scanner-only record hash disagreement (TESTS-06 C4: "Hold two valid hashes fixed and change the third: scanner only
//    ... Scanner-only gives driver's HC(k) after successful apply"): the scan-record-hash seam key (seams-live.mjs) makes the
//    scanner's own record hash of line k (store.ts parseLine) the digest the file's line k carries, so the scanner accepts the
//    line; the engine's registered hash and the held backing's independent expected hash are computed separately and stay the
//    true one; registerHash passes, the event commits, and the driver's comparison refuses: HISTORY_CONFLICT "combined event
//    chain did not match held input" at k (replay-held-combined-owner.ts). A digest copied from the scanner would move the
//    refusal earlier (FACTS_UNAVAILABLE at registerHash).
// Contrast (the parent, 66cda781, this file copied into a parent tree): #test-seams has neither seam key, so every row stops at
// its first arming ("seam key unknown").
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

import {LINE_LIMIT} from '../src/s1/foundation.ts';
import {formatTwoLineBytes} from '../src/capacity.ts';
import {EntityRuntime} from '../src/entity-runtime.ts';
const SCAN_UNKNOWN='seam key unknown: #test-seams has no setScanRecordHashForTests (the scanner record-hash seam key, MEM-01 3C C4)';
const armScan=values=>{if(typeof seams.setScanRecordHashForTests!=='function')throw new Error(SCAN_UNKNOWN);seams.setScanRecordHashForTests(values);};
const disarmScan=()=>{if(typeof seams.setScanRecordHashForTests==='function')seams.setScanRecordHashForTests(undefined);};
// Observation (and, for the length row, the hasher's reported length at one append): the backing's append and registerHash.
const APPEND=P.append,REGISTER=P.registerHash,BEGIN=EntityRuntime.prototype.begin;
let onAppend,appended=[],registered=[],lastRuntime;
P.append=function(...args){appended.push(this.table.length);return onAppend?onAppend.call(this,APPEND,args):APPEND.apply(this,args);};
P.registerHash=function(...args){const row={position:this.table.length,hash:args[0]};registered.push(row);const out=REGISTER.apply(this,args);row.ok=true;return out;};
EntityRuntime.prototype.begin=function(...args){lastRuntime=this;return BEGIN.apply(this,args);};
after(()=>{P.append=APPEND;P.registerHash=REGISTER;EntityRuntime.prototype.begin=BEGIN;disarmScan();});
const resetAll=()=>{reset();disarmScan();onAppend=undefined;appended=[];registered=[];};
const LTL=p=>({name:'EngineError',code:'INVALID_HISTORY',message:'LINE_TOO_LONG',detail:{position:p,reason:'LINE_TOO_LONG'}});
const view=o=>o.r.withRead(()=>JSON.stringify({head:o.r.state.head,root:o.r.state.stateRoots[o.r.state.events.length-1],hashes:[...o.r.state.eventHistoryHashes]}));
/** As historyFile, with the line at position p padded with spaces after its first brace to exactly bytes bytes before its LF:
 * the same JSON value, a longer held line. */
const paddedFile=(events,p,bytes)=>historyFile(events,(row,position)=>{const text=JSON.stringify(row);if(position!==p)return text;
  const pad=bytes-Buffer.byteLength(text);if(pad<0)throw new Error('line '+p+' is already longer');return '{'+' '.repeat(pad)+text.slice(1);});

test('C4 LINE_TOO_LONG at the canonical line length (the append site): one past LINE_LIMIT+1 is INVALID_HISTORY / LINE_TOO_LONG at p from the held backing\'s append, at genesis and later, after the scanner read the whole line and append\'s stableHeld(); nothing is published, nothing committed at p, not a source failure; at exactly LINE_LIMIT+1 the append passes and the replay is the healthy one',()=>{
  resetAll();const events=fixture('budget-set-v2'),file=historyFile(events),ranges=lineRanges(file);
  const healthy=open(file);let want;try{assert.equal(healthy.error,undefined);want=view(healthy);}finally{resetAll();healthy.close();}
  for(const p of [0,5])for(const over of [1,0]){
    resetAll();const label='at '+p+(over?', L = LINE_LIMIT+2':', L = LINE_LIMIT+1');
    const n=LINE_LIMIT+1+over-(formatTwoLineBytes(p,1)-1);
    assert.equal(formatTwoLineBytes(p,n),LINE_LIMIT+1+over,'precondition: the line length the reported event length gives');
    let site;
    onAppend=function(original,args){
      if(this.table.length!==p)return original.apply(this,args);
      const state=lastRuntime.state,real=state.hasher;
      assert.equal(real.count,p+1,'the installed hasher has pushed the accepted event');
      const from=seams.heldDescriptorTrace.length;
      state.hasher=new Proxy(real,{get(target,name){if(name==='lastEventBytes')return n;const value=Reflect.get(target,name,target);return typeof value==='function'?value.bind(target):value;}});
      try{return original.apply(this,args);}
      catch(error){site={error,length:this.table.length,provisional:this.hasProvisional,calls:seams.heldDescriptorTrace.slice(from).map(c=>c.op),
        wholeLine:seams.heldDescriptorTrace.slice(0,from).some(c=>c.op==='read'&&c.position<=ranges[p][0]&&c.position+c.count>=ranges[p][1])};throw error;}
      finally{state.hasher=real;}
    };
    const o=open(file,{before:fd=>arm({fd})}),seen={error:o.error,backing:observed,commits};resetAll();
    try{
      if(!over){assert.equal(seen.error,undefined,label+': got '+described(seen.error));assert.equal(view(o),want,label+': the healthy replay');continue;}
      assert.deepEqual(tuple(seen.error),LTL(p),label+': got '+described(seen.error));
      assert.ok(site!==undefined,label+': refused by the held backing\'s append');
      assert.equal(site.error,seen.error,label+': the replay ends with that refusal');
      assert.deepEqual(site.calls,['fstat'],label+': after append\'s stableHeld() stat and nothing else held');
      assert.equal(site.wholeLine,true,label+': the scanner had read the whole line');
      assert.deepEqual([site.length,site.provisional],[p,false],label+': nothing published');
      assert.equal(seen.commits,p,label+': nothing committed at '+p);
      assert.equal(seen.backing.sourceFailure,undefined,label+': a validation refusal, not a held-source failure');
    }finally{o.close();}
  }
});

test('C4 the scanner\'s raw line limit (the other site): a held line of exactly LINE_LIMIT bytes before its LF replays (its canonical length is small); one byte more is INVALID_HISTORY / LINE_TOO_LONG at p from the scanner, inside its reads of the line, and the line never reaches the held backing',()=>{
  resetAll();const events=fixture('budget-set-v2'),p=5;
  for(const extra of [0,1]){
    resetAll();const file=paddedFile(events,p,LINE_LIMIT+extra),[a,b]=lineRanges(file)[p],label=(LINE_LIMIT+extra)+' bytes before the LF';
    assert.equal(b-a,LINE_LIMIT+extra+1,'precondition: the held line\'s length');
    const o=open(file,{before:fd=>arm({fd})}),trace=seams.heldDescriptorTrace.map(c=>({...c})),seen={error:o.error,backing:observed,commits,appended:[...appended]};resetAll();
    try{
      if(!extra){assert.equal(seen.error,undefined,label+': got '+described(seen.error));assert.equal(o.r.withRead(()=>canonicalEncode(o.r.state.events[p])),canonicalEncode(events[p]),label);continue;}
      assert.deepEqual(tuple(seen.error),LTL(p),label+': got '+described(seen.error));
      const last=trace.at(-1);
      assert.ok(last.op==='read'&&last.position>a&&last.position<b,label+': the last held call is the scanner\'s read inside line '+p+': '+JSON.stringify(last));
      assert.ok(!seen.appended.includes(p),label+': the held backing\'s append never ran at '+p);
      assert.equal(seen.commits,p,label);
      assert.equal(seen.backing.sourceFailure,undefined,label+': not a held-source failure');
    }finally{o.close();}
  }
});

test('C4 the scanner-only record hash disagreement: with the scanner\'s own record hash of line k made the digest that line carries, the engine\'s registered hash and the held backing\'s expected hash stay the true one, registerHash passes, the event commits, and the driver refuses: HISTORY_CONFLICT "combined event chain did not match held input" at k; without the seam the scanner refuses the same line ("record integrity check failed" at k)',t=>{
  const limit=Error.stackTraceLimit;Error.stackTraceLimit=Infinity;t.after(()=>{Error.stackTraceLimit=limit;});
  resetAll();const events=fixture('budget-set-v2'),k=5;
  let previous=null,truth;for(let p=0;p<=k;p++){const h=recordHash(previous,events[p],p);if(p===k)truth={previous,hash:h};previous=h;}
  const digest=truth.hash.slice(0,-1)+(truth.hash.at(-1)==='0'?'1':'0');
  const file=historyFile(events,(row,position)=>JSON.stringify(position===k?{...row,recordHash:digest}:row));
  let seen=(()=>{const o=open(file),s={error:o.error,commits};resetAll();o.close();return s;})();
  assert.deepEqual(tuple(seen.error),{name:'EngineError',code:'INVALID_HISTORY',message:'record '+k+': record integrity check failed',detail:{position:k,reason:'RECORD_INTEGRITY'}},'without the seam: got '+described(seen.error));
  assert.equal(seen.commits,k);
  const o=open(file,{before:()=>armScan({position:k,digest})});
  const computations=seams.scanRecordHashTrace.map(c=>({...c}));
  seen={error:o.error,backing:observed,commits,registered:registered.filter(r=>r.position===k)};resetAll();
  try{
    assert.deepEqual(tuple(seen.error),{name:'EngineError',code:'HISTORY_CONFLICT',message:'combined event chain did not match held input',detail:{reason:'CHANGED_DURING_RUN',position:k}},'got '+described(seen.error));
    assert.ok(computations.length>=3,'the record hash of '+k+' was computed by the scanner, the engine and the backing: '+computations.length);
    assert.equal(computations[0].replaced,true,'the first computation is replaced');
    assert.match(computations[0].stack,/parseLine/,'and it is the scanner\'s parse of the held line (store.ts parseLine)');
    assert.ok(computations.slice(1).every(c=>!c.replaced),'no other computation is replaced');
    assert.ok(computations.slice(1).some(c=>/RecordChain\.push/.test(c.stack)),'the engine\'s hasher computed its own');
    assert.ok(computations.slice(1).some(c=>/HeldEventBacking\.append/.test(c.stack)),'the held backing computed its expected hash itself');
    assert.deepEqual(seen.registered,[{position:k,hash:truth.hash,ok:true}],'registerHash at '+k+': the engine\'s true hash, equal to the expected one, accepted');
    assert.equal(seen.commits,k+1,'the event at '+k+' committed: the refusal comes after a successful apply');
    assert.equal(seen.backing.sourceFailure,undefined,'not a held-source failure');
  }finally{o.close();}
});
