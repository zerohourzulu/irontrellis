// MEM-01 3C commit C1 (PSEUDOCODE-06 C2 offer() and discard(); TESTS-06 C7 with the spool still on): the held driver offers
// each scanned line (its position and its byte range in the held history) to the event backing before the event is applied.
// The backing takes an offer only with no offer or provisional event outstanding, at the committed table's length, starting
// at the committed end and ending within the held history's size; anything else is READ_UNAVAILABLE / FACTS_UNAVAILABLE with
// no position, and changes nothing. While the spool is on the offer changes nothing else: append takes it, commit moves the
// committed end to its end, discard clears it. Routes that are not the held driver never offer (Blind-8).
// Contrast (the parent, 10188c7f): the driver offers nothing and the backing has no offer, so every expectation about offers
// fails on its assertion; the head-parity rows (the semantic rejection, AFTER_PUSH primary, a session's later write) pass
// on both.
import test, {after} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {recordHash} from '../src/hash.ts';
import {STORE_LINE_VERSIONS} from '../src/store.ts';
import {replayHeldWithCombinedOwner} from '../src/replay-held-combined-owner.ts';
import {AuthenticatedEventReader} from '../src/s1/foundation.ts';
import {IndexedEventBacking} from '../src/indexed-event-backing.ts';
import {tracked} from './support/tmp.mjs';
const here=path.dirname(fileURLToPath(import.meta.url)),root=path.resolve(here,'../../..');
const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'held-3c-c1-')));
const fixture=name=>JSON.parse(fs.readFileSync(path.join(root,'conformance/v2-regenerated/histories',name+'.json'),'utf8'));
/** A format-2 history file of these events (a valid record chain), as the ledger tests write one. */
function historyFile(events){
  let previousHash=null;const file=path.join(temp(),'history.jsonl');
  fs.writeFileSync(file,events.map((event,position)=>{const next=recordHash(previousHash,event,position);const row={version:STORE_LINE_VERSIONS['irontrellis-event/2'],previousHash,event,recordHash:next};previousHash=next;return JSON.stringify(row);}).join('\n')+'\n');
  return file;
}
/** Each line's byte range in the file: [start, end) with the LF inside. */
function lineRanges(file){const bytes=fs.readFileSync(file),out=[];let start=0;for(let i=0;i<bytes.length;i++)if(bytes[i]===10){out.push([start,i+1]);start=i+1;}return out;}
const LEDGERS=[['default ledger',()=>undefined],['stage-3A ledger',()=>new OwnerMemoryLedger({stage3A:true})]];
/** The held driver over a file; the caller closes the returned owner. */
function replayFile(file,memoryLedger){
  const fd=fs.openSync(file,'r');
  try{return replayHeldWithCombinedOwner(fd,{...(memoryLedger===undefined?{}:{memoryLedger}),plannedRoots:[],storeOptions:{tempParent:temp()}});}
  finally{fs.closeSync(fd);}
}
const outcome=fn=>{try{fn();return 'ok';}catch(error){return {name:error?.name,code:error?.code,reason:error?.detail?.reason,position:error?.detail?.position};}};
import {applyEvent} from '../src/replay.ts';
import {createOrdinaryReplayState} from '../src/state.ts';
import {installEntityRuntime,entityRuntime} from '../src/entity-runtime.ts';
import {openSessionLoadedReplay} from '../src/session-loaded-replay.ts';

const FA={name:'RecordStoreError',code:'READ_UNAVAILABLE',reason:'FACTS_UNAVAILABLE',position:undefined};
const proto=IndexedEventBacking.prototype,original={offer:proto.offer,append:proto.append,commit:proto.commit,discard:proto.discard};
let trace,probeAt,probes,discardProbe;
proto.offer=function(...args){
  trace?.push(['offer',...args]);
  if(probeAt!==undefined&&args[0]===probeAt.position){
    // TESTS-06 C7: before genesis a gap, then the wrong position, a start off the committed end, an empty range, an end past
    // the held size and a non-integer; each refused and changing nothing, then the driver's own offer, then the same twice.
    const [p,a,b]=args,size=probeAt.size,rows=[[p+1,a,b],...(p>0?[[p-1,a,b]]:[]),[p,a+1,b],[p,a,a],[p,a,size+1],[p,a+0.5,b],[p,a,b+0.5]];
    probeAt=undefined;for(const row of rows)probes.push([row,outcome(()=>original.offer.apply(this,row))]);
    original.offer.apply(this,args);probes.push([args,'ok']);probes.push([args,outcome(()=>original.offer.apply(this,args))]);return;
  }
  return original.offer.apply(this,args);
};
proto.append=function(event){trace?.push(['append',this.table.length]);return original.append.call(this,event);};
proto.commit=function(leaf){const p=this.table.length;original.commit.call(this,leaf);trace?.push(['commit',p]);};
proto.discard=function(){original.discard.call(this);const d=discardProbe;if(d!==undefined&&this.table.length===d.position){discardProbe=undefined;d.seen={table:this.table.length,provisional:this.hasProvisional,rows:d.rows.map(row=>[row,outcome(()=>original.offer.apply(this,row))])};}};
after(()=>{Object.assign(proto,original);});
const reset=()=>{trace=undefined;probeAt=undefined;probes=undefined;discardProbe=undefined;};

for(const [label,ledger] of LEDGERS)test('C1 offers, '+label+': the held driver offers each scanned line, with its byte range, before its event is applied',()=>{
  reset();const events=fixture('budget-set-v2'),file=historyFile(events),ranges=lineRanges(file);trace=[];
  const r=replayFile(file,ledger());const seen=trace;reset();
  try{assert.equal(r.scan.lineCount,events.length);}finally{r.recordView.close();}
  assert.deepEqual(seen,ranges.flatMap(([start,end],p)=>[['offer',p,start,end],['append',p],['commit',p]]));
});

for(const [label,ledger] of LEDGERS)for(const k of [0,3])test('C1 offers, '+label+', at '+k+': an invalid offer is FACTS_UNAVAILABLE with no position and changes nothing; a second offer is refused',()=>{
  reset();const events=fixture('budget-set-v2'),file=historyFile(events),size=fs.statSync(file).size,[a,b]=lineRanges(file)[k];
  probeAt={position:k,size};probes=[];
  const r=replayFile(file,ledger());const rows=probes;reset();
  try{assert.equal(r.scan.lineCount,events.length,'the replay completes after the refused offers');}finally{r.recordView.close();}
  const invalid=[[k+1,a,b],...(k>0?[[k-1,a,b]]:[]),[k,a+1,b],[k,a,a],[k,a,size+1],[k,a+0.5,b],[k,a,b+0.5]];
  assert.deepEqual(rows,[...invalid.map(row=>[row,FA]),[[k,a,b],'ok'],[[k,a,b],FA]]);
});

for(const [label,ledger] of LEDGERS)test('C1 offers, '+label+': a semantic rejection at k keeps the head INVALID_HISTORY; discard clears the offer and the next offer starts at the committed end',()=>{
  reset();const events=fixture('budget-set-v2'),k=5;events[k]={...events[k],timestamp:events[k-1].timestamp-1};
  const file=historyFile(events),[a,b]=lineRanges(file)[k];
  const d=discardProbe={position:k,rows:[[k,a+1,b],[k,a,b],[k,a,b]]};let error;
  try{replayFile(file,ledger()).recordView?.close();}catch(e){error=e;}
  reset();
  assert.equal(error?.code,'INVALID_HISTORY');assert.equal(error.message,'history rejected at position 5: EVENT_TIME_REGRESSION (timestamps must not decrease)');
  assert.deepEqual(error.detail,{position:5,reason:'HISTORY_REJECTED',code:'EVENT_TIME_REGRESSION'}); // MR-346: reason HISTORY_REJECTED beside the code
  assert.deepEqual(d.seen,{table:k,provisional:false,rows:[[[k,a+1,b],FA],[[k,a,b],'ok'],[[k,a,b],FA]]});
});

const readerPublish=AuthenticatedEventReader.prototype.publishProvisional;let afterPushAt,afterPush;
AuthenticatedEventReader.prototype.publishProvisional=function(event,row){readerPublish.call(this,event,row);if(afterPushAt!==undefined&&this.table.length===afterPushAt&&row.offset>0){afterPushAt=undefined;throw afterPush;}};
const ledgerRefuse=OwnerMemoryLedger.prototype.refuse;let refuseFault;
OwnerMemoryLedger.prototype.refuse=function(...args){if(refuseFault!==undefined&&afterPush!==undefined&&afterPushAt===undefined){const e=refuseFault;refuseFault=undefined;throw e;}return ledgerRefuse.apply(this,args);};
after(()=>{AuthenticatedEventReader.prototype.publishProvisional=readerPublish;OwnerMemoryLedger.prototype.refuse=ledgerRefuse;});
for(const [label,ledger] of LEDGERS)test('C1 offers, '+label+": a failure after the provisional push at a nonzero offset stays primary ('AFTER_PUSH'), the offer is cleared",()=>{
  reset();const events=fixture('budget-set-v2'),k=6,file=historyFile(events),[a,b]=lineRanges(file)[k],cleanup=new Error('CLEANUP');
  afterPushAt=k;afterPush=new Error('AFTER_PUSH');const d=discardProbe={position:k,rows:[[k,a,b]]};const stage3A=label.startsWith('stage');if(stage3A)refuseFault=cleanup;
  let error;try{replayFile(file,ledger()).recordView?.close();}catch(e){error=e;}
  const primary=afterPush,left=refuseFault;afterPush=undefined;afterPushAt=undefined;refuseFault=undefined;reset();
  assert.equal(error,primary,'AFTER_PUSH is the primary: got '+error?.message);
  if(stage3A){assert.equal(left,undefined,'the cleanup fault ran');const secondary=error.cleanupError;assert.ok(secondary instanceof AggregateError&&secondary.errors.includes(cleanup),'the cleanup error is secondary, reported by the close');}
  assert.deepEqual(d.seen,{table:k,provisional:false,rows:[[[k,a,b],'ok']]});
});

test('C1 offers (Blind-8): a runtime that no held driver built (no held size) refuses an offer, FACTS_UNAVAILABLE',()=>{
  reset();
  const state=createOrdinaryReplayState('irontrellis-event/2');installEntityRuntime(state,{tempParent:temp()});
  const runtime=entityRuntime(state);
  try{assert.deepEqual(outcome(()=>runtime.eventPayloads.offer(0,0,1)),FA);}finally{runtime.close();}
});

test('C1 offers (Blind-8, head parity): a session writes after the held replay with no offer, one reader epoch per append as before',()=>{
  reset();const events=fixture('budget-set-v2'),file=historyFile(events.slice(0,-1)),fd=fs.openSync(file,'r');
  let opened;try{opened=openSessionLoadedReplay(fd,{storeOptions:{tempParent:temp()}});}finally{fs.closeSync(fd);}
  assert.equal(opened.kind,'SESSION');const session=opened.replay;
  try{
    trace=[];
    const metrics=session.withMutation(s=>{const result=applyEvent(s,events.at(-1));assert.equal(result.ok,true,result.reason);return entityRuntime(s).eventPayloads.metrics();});
    assert.deepEqual(trace,[['append',events.length-1],['commit',events.length-1]],'the session write made no offer');
    assert.equal(metrics.committedEvents,events.length);assert.equal(metrics.appends,events.length);assert.equal(metrics.readerEpochs,events.length);
  }finally{reset();session.close();}
});
