// MEM-01 3C commit C1 (RULINGS-07 Fable F4; TESTS-06 C3 with the spool still on): the event backing keeps the first genuine
// failure of its source reads and identity checks, and EntityRuntime.commit(), reject() and the read exit look at it first.
// A failure that a transition swallowed (state.ts's genesis comparison in WITNESSES_BOUND), or that a wrapper caught before
// returning normally, can never let its event commit: a rejection after it is fatal, and the saved failure is the error the
// caller sees, with cleanup errors attached once. The shared apply wrapper (replay.ts) is unchanged.
// The source fault is the reader's own identity check failing (its pre-read stat no longer matches): the test drops that
// position from the reader's cache, moves the reader's saved ctime for one read, and restores it right after, so the
// refusal is the head's own HISTORY_CONFLICT instance and later reads succeed again (a transient fault).
// Contrast (the parent, 10188c7f): the genesis case reports INVALID_HISTORY / TRANSITION_INVALID, the swallowed fault with an
// ok result commits and the replay passes, and a read that swallowed the fault returns its value.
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
import {EntityRuntime} from '../src/entity-runtime.ts';
import {CompactRecordStore} from '../src/s1/compact-record-store.ts';
import {replay} from '../src/replay.ts';
import * as signer from '../src/signer.ts';
import {keyPairFromPrivateKey} from '../src/crypto/suites.ts';
import * as tp from '../src/transparency/index.ts';

// ---- the source fault, at the reader (see the header) ----
const readerGet=AuthenticatedEventReader.prototype.get;
let fault; // {when(reader, position): boolean, thrown?: the reader's own error}
AuthenticatedEventReader.prototype.get=function(position){
  const f=fault;
  if(f!==undefined&&!('thrown' in f)&&Number.isSafeInteger(position)&&position>=0&&position<this.table.length&&f.when(this,position)){
    const cached=this.cache.get(position);if(cached!==undefined){this.cache.delete(position);this.cacheBytes-=cached.bytes;}
    const before=this.before;this.before=Object.freeze({...before,ctimeNs:before.ctimeNs+1n});
    try{return readerGet.call(this,position);}catch(error){f.thrown=error;throw error;}finally{this.before=before;}
  }
  return readerGet.call(this,position);
};
after(()=>{AuthenticatedEventReader.prototype.get=readerGet;});
const inGenesisComparison=()=>/\bapplyWitnessesBound\b/.test(new Error().stack??'');

// ---- a format-2 WITNESSES_BOUND whose registration is the witness's signed receipt of this genesis ----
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

// ---- call logs (wrappers that call through) ----
const runtimeReject=EntityRuntime.prototype.reject;let rejects;
EntityRuntime.prototype.reject=function(...args){const row={fatal:args[0]??true,runtime:this};rejects?.push(row);try{return runtimeReject.apply(this,args);}catch(error){row.threw=error;throw error;}};
const backingAppend=IndexedEventBacking.prototype.append,backingCommit=IndexedEventBacking.prototype.commit;let swallowAt,swallowed,committed;
IndexedEventBacking.prototype.append=function(event){
  const position=this.table.length,length=backingAppend.call(this,event);
  // A wrapper that catches a source failure and returns normally (TESTS-06 C3: "force a wrapper to return normally").
  if(position===swallowAt){swallowAt=undefined;fault={when:(_reader,p)=>p===0};try{this.get(0);}catch(error){swallowed={error};}}
  return length;
};
IndexedEventBacking.prototype.commit=function(leaf){const position=this.table.length;backingCommit.call(this,leaf);committed?.push(position);};
const storeCommit=CompactRecordStore.prototype.commit;let commitFault,commitFaults=0;
CompactRecordStore.prototype.commit=function(...args){if(commitFault!==undefined&&swallowed!==undefined){commitFaults++;const e=commitFault;commitFault=undefined;throw e;}return storeCommit.apply(this,args);};
const ledgerRefuse=OwnerMemoryLedger.prototype.refuse;let refuseFault;
OwnerMemoryLedger.prototype.refuse=function(...args){if(refuseFault!==undefined&&(swallowed!==undefined||fault?.thrown!==undefined)){const e=refuseFault;refuseFault=undefined;throw e;}return ledgerRefuse.apply(this,args);};
after(()=>{EntityRuntime.prototype.reject=runtimeReject;IndexedEventBacking.prototype.append=backingAppend;IndexedEventBacking.prototype.commit=backingCommit;CompactRecordStore.prototype.commit=storeCommit;OwnerMemoryLedger.prototype.refuse=ledgerRefuse;});
const reset=()=>{fault=undefined;rejects=undefined;swallowAt=undefined;swallowed=undefined;committed=undefined;commitFault=undefined;commitFaults=0;refuseFault=undefined;};

function failure(file,memoryLedger){try{const r=replayFile(file,memoryLedger);r.recordView?.close();return undefined;}catch(error){return error;}}

for(const [label,ledger] of LEDGERS){
  test('C1 F4, '+label+': a source failure swallowed by the genesis comparison (state.ts:1219) is the refusal, not INVALID_HISTORY, and the rejection is fatal',async()=>{
    reset();const {events,position}=await witnessedEvents(),file=historyFile(events);
    // Healthy control: the registration verifies against this genesis.
    {const r=replayFile(file,ledger());try{assert.equal(r.withRead(()=>r.state.boundWitnesses[0].registration.index),0);}finally{r.recordView.close();}}
    fault={when:inGenesisComparison};rejects=[];
    const error=failure(file,ledger()),f=fault,log=rejects;reset();
    assert.ok(f.thrown!==undefined,'the fault fired inside the genesis comparison');
    assert.equal(f.thrown.code,'HISTORY_CONFLICT');assert.equal(f.thrown.detail.reason,'CHANGED_DURING_RUN');
    assert.equal(error,f.thrown,'the saved source failure is the error the replay throws: got '+error?.code+' '+error?.message);
    // reject(false) after the returned rejection is made fatal and throws; the wrapper's own reject() throws the same value.
    assert.deepEqual(log.map(row=>({fatal:row.fatal,threw:row.threw===f.thrown})),[{fatal:false,threw:true},{fatal:true,threw:true}]);
    const runtime=log[0].runtime;assert.equal(runtime.rejectedEvents,1);assert.equal(runtime.acceptedEvents,position);assert.equal(runtime.stopped,true);
  });

  test('C1 F4, '+label+': a wrapper that swallows a source failure and returns normally cannot let its event commit',()=>{
    reset();const events=fixture('budget-set-v2'),k=4,file=historyFile(events);
    swallowAt=k;committed=[];
    const error=failure(file,ledger()),thrown=swallowed?.error,positions=committed;reset();
    assert.ok(thrown!==undefined&&thrown.code==='HISTORY_CONFLICT','the fault fired after the append at '+k);
    assert.equal(error,thrown,'the saved source failure is the error the replay throws: got '+(error===undefined?'a passing replay':error.code+' '+error.message));
    assert.deepEqual(positions,Array.from({length:k},(_,p)=>p),'nothing at or after position '+k+' was committed');
  });

  test('C1 F4, '+label+': with a saved source failure an injected commit fault is never reached (the check is the first statement)',()=>{
    reset();const events=fixture('budget-set-v2'),k=4,file=historyFile(events);
    swallowAt=k;commitFault=new Error('COMMIT_FAULT');
    const error=failure(file,ledger()),thrown=swallowed?.error,faults=commitFaults;reset();
    assert.ok(thrown!==undefined,'the fault fired');
    assert.equal(error,thrown,'the saved failure is primary: got '+error?.message);
    assert.equal(faults,0,'the store commit never ran');
  });
}

test('C1 F4, stage-3A ledger: a cleanup fault in the fatal rejection is attached once to the saved failure',()=>{
  reset();const events=fixture('budget-set-v2'),k=4,file=historyFile(events),cleanup=new Error('CLEANUP_FAULT');
  swallowAt=k;refuseFault=cleanup;
  const error=failure(file,new OwnerMemoryLedger({stage3A:true})),thrown=swallowed?.error,left=refuseFault;reset();
  assert.ok(thrown!==undefined,'the fault fired');
  assert.equal(error,thrown,'the saved failure is primary: got '+(error===undefined?'a passing replay':error.message));
  assert.equal(left,undefined,'the injected refusal fault ran');
  assert.deepEqual(error.cleanupErrors,[cleanup],'the cleanup error is attached once');
});

for(const [label,ledger] of LEDGERS){
  test('C1 F4, '+label+': a read that swallows a source failure throws it at the read exit, normal or not',()=>{
    reset();const file=historyFile(fixture('budget-set-v2'));
    for(const exit of ['normal','throwing']){
      const r=replayFile(file,ledger()),later=new Error('LATER');
      try{
        fault={when:(_reader,p)=>p===0};
        const error=outcomeOf(()=>r.withRead(()=>{try{void r.state.events[0];}catch{}if(exit==='throwing')throw later;return 'value';}));
        const thrown=fault.thrown;fault=undefined;
        assert.ok(thrown!==undefined&&thrown.code==='HISTORY_CONFLICT','the fault fired in the read');
        assert.equal(error,thrown,exit+' exit: the saved failure is the error the read throws: got '+(error==='value'?'the value':error?.message));
      }finally{fault=undefined;r.recordView.close();}
    }
  });
}
const outcomeOf=fn=>{try{return fn();}catch(error){return error;}};

test('C1 F4: an ordinary invalid event with no source failure keeps the head INVALID_HISTORY at its position and code',()=>{
  reset();const events=fixture('budget-set-v2'),k=5;events[k]={...events[k],timestamp:events[k-1].timestamp-1};
  const error=failure(historyFile(events),undefined);
  assert.equal(error?.code,'INVALID_HISTORY');assert.equal(error.message,'history rejected at position 5: EVENT_TIME_REGRESSION (timestamps must not decrease)');
  assert.deepEqual(error.detail,{position:5,reason:'HISTORY_REJECTED',code:'EVENT_TIME_REGRESSION'}); // MR-346: reason HISTORY_REJECTED beside the code
});
