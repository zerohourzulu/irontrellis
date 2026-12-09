// MEM-01 3C commit C4 (PSEUDOCODE-06 C1 stableHeld() and scan identity, C3's cold load; RULINGS-07 F4; TESTS-06 C1 "Change
// between captured identity and scan-entry stat ... Change only at scan end with no later access", C2, C3 "Change identity
// precisely inside state.ts:1219"): the held-descriptor seam keys of test/support/seams-live.mjs DURING the scan. Sites: the
// scanner's own entry stat, last-byte read, chunk reads and final identity check (its own refusals: nothing reaches the held
// backing); the held backing's stableHeld() at the replay's own accesses; the genesis read inside the transition that swallows
// errors (state.ts:1219, WITNESSES_BOUND), at a hit and, after a planned root trims the cache, at a cold load; and a row's own
// reads of an earlier event during the scan, cold in one epoch and a hit in the next (the cache across events, MEM-01 3C C3).
// Each refusal at the held source is the head's code and text, the saved F4 failure, and the error the replay ends with.
// The faults come only from the seam keys (the backing's offer and commit are observed; a row reads through the backing).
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

import {replay} from '../src/replay.ts';
import * as signer from '../src/signer.ts';
import {keyPairFromPrivateKey} from '../src/crypto/suites.ts';
import * as tp from '../src/transparency/index.ts';
/** A replay with the keys armed on its descriptor from the start, and what it left: its error, the held calls and fires, the
 * held backing (if any line was offered), its commits. */
function replayWith(file,keys,options={}){
  const o=open(file,{...options,before:fd=>{if(keys!==undefined)arm({fd,...keys});options.before?.(fd);}});
  const seen={error:o.error,ops:traceOps(),counts:{...seams.heldDescriptorFired},backing:observed,commits};
  reset();o.close();return seen;
}
/** At a held-source refusal during the replay: the head's tuple, the saved F4 failure is that same error. */
function savedRefusal(seen,expected,label){
  assert.deepEqual(tuple(seen.error),expected,label+': got '+described(seen.error));
  assert.ok(seen.backing!==undefined,label+': the held backing was built');
  assert.equal(seen.backing.sourceFailure?.value,seen.error,label+': the replay ends with the saved source failure');
}
/** The frame that called foundation.ts identity() (the scanner's own checks, or the held backing's stableHeld()). */
const identityCaller=()=>{const lines=(new Error().stack??'').split('\n'),i=lines.findIndex(l=>/\bat identity \(/.test(l));return i<0?'':lines[i+1]??'';};
const plain=v=>JSON.parse(JSON.stringify(v));
async function witnessedEvents(){
  const events=fixture('witness-bound-v2'),at=events.findIndex(e=>e.type==='WITNESSES_BOUND'),prefix=events.slice(0,at);
  const base=replay(prefix);assert.equal(base.status,'ACCEPTED');
  const owner=signer.signerFromKeyPair(keyPairFromPrivateKey('ed25519','owner:1','0x'+(0x1001).toString(16).padStart(64,'0')));
  const note=tp.noteSignerFromSeed('witness-a.example.org',new Uint8Array(32).fill(0x51)),verifierKey=tp.verifierKey(note.name,note.publicKey),origin='witness-a.example.org/log';
  const entry={version:tp.WITNESS_ENTRY_VERSION,kind:'REGISTERED',historyId:base.state.eventHistoryHashes[0],genesis:prefix[0],receivedAt:1_767_225_600_000};
  const tree=new tp.MerkleTree();tree.append(tp.entryLeafHash(entry));
  const registration=plain(tp.buildReceipt({origin,verifierKey,entry,index:0,checkpoint:tp.signNote(tp.formatCheckpoint(origin,1,tree.root(1)),note),inclusionProof:tree.inclusionProof(0,1)}));
  const data={witnesses:[{url:'https://witness-a.example.org',verifierKey,name:'witness-a',registration}],policy:{quorum:1,requireOnOpen:true,maxUnwitnessedEvents:100}};
  const bound=plain(await signer.signControlEvent(owner,{id:'binding:registered',type:'WITNESSES_BOUND',timestamp:base.head.canonicalTime,data},base.state.genesis.domain,base.head,'sha256'));
  return {events:[...prefix,bound],position:at};
}
const view=o=>o.r.withRead(()=>JSON.stringify({head:o.r.state.head,root:o.r.state.stateRoots[o.r.state.events.length-1],hashes:[...o.r.state.eventHistoryHashes]}));

test('C4 the scanner\'s own stats and reads: a stat failure at the scan\'s entry is "cannot read history" before any line (no backing, nothing saved); a thrown chunk read is the scanner\'s HU, a premature zero (at the last-byte read or a chunk) its HC with no position, before any line; positive short reads are read on (the healthy replay); a changed byte of a line as the scanner reads it is the scanner\'s own INVALID_HISTORY at that position, nothing saved',()=>{
  reset();const events=fixture('budget-set-v2'),k=7,file=historyFile(events),size=fs.statSync(file).size,ranges=lineRanges(file),bytes=fs.readFileSync(file);
  const lastByte=c=>c.op==='read'&&c.length===1&&c.position===size-1,chunk=c=>c.op==='read'&&c.length>1;
  for(const [label,keys,expected,ops] of [
    ['a stat failure at the scan\'s entry',{statThrow:{when:c=>c.seq===1}},HU,['fstat']],
    ['a thrown chunk read',{readThrow:{when:chunk}},HU,['fstat','read','read']],
    ['a premature zero at the last-byte read',{zeroRead:{when:lastByte}},HC(),['fstat','read']],
    ['a premature zero at a chunk read',{zeroRead:{when:chunk}},HC(),['fstat','read','read']],
  ]){
    const seen=replayWith(file,keys);
    assert.deepEqual(tuple(seen.error),expected,label+': got '+described(seen.error));
    assert.deepEqual(seen.ops,ops,label+': refused by the scanner before any line');
    assert.equal(seen.backing,undefined,label+': no line was offered, no held backing, nothing saved');
  }
  const healthy=open(file);let short;
  try{
    short=open(file,{before:fd=>arm({fd,shortRead:{count:97}})});const reads=seams.heldDescriptorTrace.filter(c=>c.op==='read'),counts={...seams.heldDescriptorFired};disarm();
    assert.equal(short.error,undefined,'short reads: got '+described(short.error));
    assert.ok(reads.length>=Math.ceil(size/97)&&reads.every(c=>c.count<=97&&c.count>0),'every scanner read short and positive: '+reads.length+' reads');
    assert.ok(counts.shortRead>=reads.length-1);
    assert.equal(view(short),view(healthy),'the same heads, root and hashes as the healthy replay');
  }finally{reset();healthy.close();short?.close();}
  const [,b]=ranges[k],at=b-4;assert.match(String.fromCharCode(bytes[at]),/[0-9a-f]/,'precondition: the last hex digit of line '+k+'\'s recordHash');
  const seen=replayWith(file,{lineBytes:{at,xor:1,when:chunk}});
  assert.deepEqual(tuple(seen.error),{name:'EngineError',code:'INVALID_HISTORY',message:'record '+k+': record integrity check failed',detail:{position:k,reason:'RECORD_INTEGRITY'}},'got '+described(seen.error));
  assert.deepEqual(seen.counts,{lineBytes:1});
  assert.equal(seen.commits,k,'the lines before '+k+' committed');
  assert.equal(seen.backing.sourceFailure,undefined,'the scanner\'s refusal is not a held-source failure of the backing');
});

test('C4 the scan\'s identity: one field changed only at the scan\'s entry stat (the identity every later check is bound to) is refused at the first held access, HC with no position, the saved F4 failure, nothing committed; one changed only at the scanner\'s final check (no later access) is the scanner\'s own HC, every line committed, nothing saved',()=>{
  reset();const events=fixture('budget-set-v2'),file=historyFile(events);
  let seen=replayWith(file,{statField:{field:'ino',when:c=>c.seq===1}});
  savedRefusal(seen,HC(),'at the entry stat');
  assert.equal(seen.commits,0,'nothing committed');assert.deepEqual(seen.counts,{statField:1});
  assert.match(seen.ops.slice(0,3).join(' '),/^fstat read read$/,'the entry stat, then the scanner\'s reads');
  seen=replayWith(file,{statField:{field:'ino',when:(c,t)=>t.some(x=>x.op==='read'&&x.length>1)&&/scanHistoryBody/.test(identityCaller())}});
  assert.deepEqual(tuple(seen.error),HC(),'at the final check: got '+described(seen.error));
  assert.deepEqual(seen.counts,{statField:1},'only the scanner\'s final check');
  assert.equal(seen.commits,events.length,'every line committed before it');
  assert.equal(seen.backing.sourceFailure,undefined,'the scanner\'s own refusal, not a held-source failure of the backing');
});

test('C4 at the held backing\'s own checks during the scan: from the offer of k on, a changed stat field is "history changed during run" (no position) and a stat failure "cannot read history" at the next held access; the replay ends with that saved F4 failure; k events committed',()=>{
  reset();const events=fixture('budget-set-v2'),k=11,file=historyFile(events);
  for(const [label,keys,expected] of [['a changed field',{statField:{field:'nlink',when:()=>offered>=k}},HC()],['a stat failure',{statThrow:{when:()=>offered>=k}},HU]]){
    const seen=replayWith(file,keys);
    savedRefusal(seen,expected,label);
    assert.equal(seen.commits,k,label+': '+k+' events committed');
    assert.ok(Object.values(seen.counts)[0]>=1,label+': fired');
  }
});

test('C4 inside the transition that swallows errors (state.ts:1219: WITNESSES_BOUND reads the genesis back): each key at that read is the saved F4 failure the replay ends with, not the transition\'s rejection. At a hit: a changed field HC, a stat failure HU, and a thrown read never fires (the replay accepts). At a cold load (a planned root just before trims the cache): a thrown read HU, a premature zero, a changed byte and a field changed after the read HC at 0; a positive short read is read on and the replay accepts',async t=>{
  const limit=Error.stackTraceLimit;Error.stackTraceLimit=Infinity;t.after(()=>{Error.stackTraceLimit=limit;});
  reset();const {events,position}=await witnessedEvents(),file=historyFile(events),[g0,g1]=lineRanges(file)[0];
  const inWB=()=>/applyWitnessesBound/.test(new Error().stack??'');
  const healthy=open(file);let want;try{assert.equal(healthy.error,undefined);want=view(healthy);}finally{reset();healthy.close();}
  const cold={plannedRoots:[position-1]};
  for(const [label,keys,options,expected] of [
    ['hit: a changed field',{statField:{field:'ino',when:inWB}},{},HC()],
    ['hit: a stat failure',{statThrow:{when:inWB}},{},HU],
    ['hit: a thrown read',{readThrow:{when:inWB}},{},undefined],
    ['cold: a thrown read',{readThrow:{when:inWB}},cold,HU],
    ['cold: a premature zero',{zeroRead:{when:inWB}},cold,HC(0)],
    ['cold: a changed byte of the genesis line',{lineBytes:{at:g0+Math.floor((g1-g0)/2),xor:1,when:inWB}},cold,HC(0)],
    ['cold: a field changed after the read',{statField:{field:'ctimeNs',when:(c,t)=>inWB()&&t.length>=2&&t[t.length-2].op==='read'}},cold,HC(0)],
    ['cold: a positive short read',{shortRead:{count:64,when:inWB}},cold,undefined],
  ]){
    const seen=replayWith(file,keys,options);
    if(expected===undefined){
      assert.equal(seen.error,undefined,label+': got '+described(seen.error));
      if(label.startsWith('hit'))assert.deepEqual(seen.counts,{},label+': a hit makes no positional read');
      else assert.ok((seen.counts.shortRead??0)>=1,label+': the genesis line was read short inside the transition');
      continue;
    }
    savedRefusal(seen,expected,label);
    assert.ok(Object.values(seen.counts).some(n=>n>=1),label+': fired inside the transition');
    assert.equal(seen.commits,position,label+': nothing committed at or after '+position);
  }
  const again=open(file,{plannedRoots:[position-1]});try{assert.equal(again.error,undefined);assert.equal(view(again),want,'the planned root changes no result');}finally{reset();again.close();}
});

test('C4 a row\'s own reads during the scan (the cache across events): an earlier event loaded cold in one epoch is a hit in the next; at that hit a changed field (HC) or a stat failure (HU) refuses before any read and the replay ends with that saved failure; the read keys make no read there and the replay completes; at a cold load during the scan a thrown read is HU, a premature zero, a changed byte and a field changed after the read HC at j, and a positive short read is read on',()=>{
  reset();const events=fixture('budget-set-v2'),k=60,j=5,file=historyFile(events),ranges=lineRanges(file),midJ=ranges[j][0]+Math.floor((ranges[j][1]-ranges[j][0])/2);
  const want=canonicalEncode(events[j]);
  for(const [label,phase,keys,expected] of [
    ['hit: a changed field','hit',{statField:{field:'mode'}},HC()],
    ['hit: a stat failure','hit',{statThrow:{}},HU],
    ['hit: a thrown read','hit',{readThrow:{}},undefined],
    ['hit: a premature zero','hit',{zeroRead:{}},undefined],
    ['hit: a changed byte','hit',{lineBytes:{at:midJ,xor:1}},undefined],
    ['hit: a short read','hit',{shortRead:{count:1}},undefined],
    ['cold: a thrown read','cold',{readThrow:{}},HU],
    ['cold: a premature zero','cold',{zeroRead:{}},HC(j)],
    ['cold: a changed byte','cold',{lineBytes:{at:midJ,xor:1}},HC(j)],
    ['cold: a field changed after the read','cold',{statField:{field:'size',when:c=>c.seq===4}},HC(j)],
    ['cold: a positive short read','cold',{shortRead:{count:64}},undefined],
  ]){
    reset();let fd,row;
    onOffer=function(p){
      if(phase==='hit'&&p===k){const before=this.metrics().eventRereads;this.get(j);row={firstCold:this.metrics().eventRereads===before+1};}
      if(p!==(phase==='hit'?k+1:k))return;
      row??={};const before=this.metrics();arm({fd,...keys});
      try{row.value=canonicalEncode(this.get(j));}catch(e){row.error=e;}
      const after=this.metrics();row.kind=after.eventCacheHits===before.eventCacheHits+1?'hit':after.eventRereads===before.eventRereads+1?'cold':'none';
      row.ops=traceOps();row.counts={...seams.heldDescriptorFired};disarm();
    };
    const o=open(file,{before:d=>{fd=d;}}),seen={error:o.error,backing:observed};reset();o.close();
    assert.ok(row!==undefined&&row.ops!==undefined,label+': the row\'s read ran during the scan');
    if(phase==='hit')assert.equal(row.firstCold,true,label+': '+j+' loaded cold at the offer of '+k);
    if(expected===undefined){
      assert.equal(row.error,undefined,label+': got '+described(row.error));assert.equal(row.value,want,label);
      assert.equal(row.kind,phase,label);assert.equal(seen.error,undefined,label+': the replay completes: got '+described(seen.error));
      if(phase==='hit'){assert.deepEqual(row.ops,['fstat'],label+': stableHeld only, no read');assert.deepEqual(row.counts,{},label);}
      continue;
    }
    assert.deepEqual(tuple(row.error),expected,label+': got '+described(row.error));
    if(phase==='hit')assert.deepEqual(row.ops,['fstat'],label+': refused before any read');
    assert.equal(seen.backing.sourceFailure?.value,row.error,label+': the saved source failure');
    assert.equal(seen.error,row.error,label+': the replay ends with it: got '+described(seen.error));
  }
});
