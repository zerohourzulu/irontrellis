// MEM-01 3C commit C2 (PSEUDOCODE-06 C3's cold load, C1 stableHeld(); READINESS-01 3C-1 rows N1 and N2; TESTS-06 C1, C2): on
// the eligible route every committed event is read back from the HELD history (its raw line, not a re-encoded canonical
// spool line), checked against its row (the independent record hash, id fingerprint, timestamp, type), with the held
// descriptor's identity checked against the scan's entry identity first.
// N1: lines not in canonical form (members in reverse order at every depth, spaces and tabs, escaped letters and slashes),
//     read back cold and then on a hit, and an event whose transition re-reads an earlier event (WITNESSES_BOUND compares
//     the genesis it reads back, state.ts:1219): results byte-identical to the spool route (the head class) and to the
//     fixture.
// A held history changed after the scan: in place with its stat fields unchanged (N2's class, made here by changing the
//     bytes the cold load reads, at the held descriptor only) is the head reader's HISTORY_CONFLICT at that position; a real
//     write (the stat fields move) is "history changed during run" with no position; a stat failure is "cannot read
//     history". Each is the saved F4 failure.
// Contrast (the parent, 8614fb8a): the events come from the spool, so the held reads do not happen and every changed-history
// row reads the value (or passes the replay); the N1 parity comparisons pass on both.
import test, {after} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {syncBuiltinESMExports} from 'node:module';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {recordHash} from '../src/hash.ts';
import {canonicalEncode} from '../src/canonical.ts';
import {formatTwoLineBytes} from '../src/capacity.ts';
import {STORE_LINE_VERSIONS} from '../src/store.ts';
import * as driver from '../src/replay-held-combined-owner.ts';
import {AuthenticatedEventReader} from '../src/s1/foundation.ts';
import {IndexedEventBacking} from '../src/indexed-event-backing.ts';
import {entityRuntime} from '../src/entity-runtime.ts';
import {tracked} from './support/tmp.mjs';
// The parent has no held backing and no private bit: there the eligible route below is the spool route, and every
// expectation about the held backing fails on its own assertion.
const held=await import('../src/held-event-backing.ts').catch(()=>undefined);
const HELD=driver.HELD_EVENT_SOURCE,Eligible=held?.HeldEventBacking??IndexedEventBacking;
const here=path.dirname(fileURLToPath(import.meta.url)),root=path.resolve(here,'../../..');
const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'held-3c-c2-')));
const fixture=name=>JSON.parse(fs.readFileSync(path.join(root,'conformance/v2-regenerated/histories',name+'.json'),'utf8'));
const sha256=bytes=>createHash('sha256').update(bytes).digest('hex');
const BS=String.fromCharCode(92);
/** A JSON string with escapes (same value): every letter a, every non-ASCII and control code unit as a four-hex-digit
 * unicode escape, every slash escaped. */
function looseString(s){let out='"';for(let i=0;i<s.length;i++){const ch=s[i],u=s.charCodeAt(i);
  if(ch==='"'||ch===BS)out+=BS+ch;else if(u<0x20||u>0x7e||ch==='a')out+=BS+'u'+u.toString(16).padStart(4,'0');else if(ch==='/')out+=BS+'/';else out+=ch;}return out+'"';}
/** The same JSON value, not in canonical form: members in reverse order at every depth, spaces and tabs, escapes. */
function loose(value){
  if(value===null||typeof value!=='object')return typeof value==='string'?looseString(value):JSON.stringify(value);
  if(Array.isArray(value))return '[ '+value.map(loose).join(' ,\t')+' ]';
  return '{\t'+Object.keys(value).reverse().map(k=>looseString(k)+' : '+loose(value[k])).join(' , ')+' }';
}
const looseRow=row=>loose(row);
/** A format-2 history file of these events (a valid record chain), each line written by serialize. */
function historyFile(events,serialize=JSON.stringify){
  let previousHash=null;const file=path.join(temp(),'history.jsonl');
  fs.writeFileSync(file,events.map((event,position)=>{const next=recordHash(previousHash,event,position);const row={version:STORE_LINE_VERSIONS['irontrellis-event/2'],previousHash,event,recordHash:next};previousHash=next;return serialize(row);}).join('\n')+'\n');
  return file;
}
/** Each line's byte range in the file: [start, end) with the LF inside. */
function lineRanges(file){const bytes=fs.readFileSync(file),out=[];let start=0;for(let i=0;i<bytes.length;i++)if(bytes[i]===10){out.push([start,i+1]);start=i+1;}return out;}
/** The canonical store lines the spool backing writes for these events (store.ts encodeLine's length). */
const spoolLineBytes=events=>events.reduce((n,event,p)=>n+formatTwoLineBytes(p,Buffer.byteLength(canonicalEncode(event))),0);
const FA={name:'RecordStoreError',code:'READ_UNAVAILABLE',reason:'FACTS_UNAVAILABLE',position:undefined};
const outcome=fn=>{try{fn();return 'ok';}catch(error){return {name:error?.name,code:error?.code,reason:error?.detail?.reason,position:error?.detail?.position};}};
const tuple=error=>error===undefined?undefined:{name:error.name,code:error.code,message:error.message,detail:error.detail===undefined?undefined:{...error.detail}};
const described=error=>error===undefined?'a passing replay':error?.code+' '+error?.message;
let heldFd;
/** The held driver over a file: by default the eligible route (the private bit on a stage-3A ledger). The descriptor stays
 * open for the owner's life (the facts owners hold it so); close() closes both. */
function open(file,{eligible=true,ledger=()=>new OwnerMemoryLedger({stage3A:true})}={}){
  const fd=fs.openSync(file,'r');heldFd=fd;let r;
  try{r=driver.replayHeldWithCombinedOwner(fd,{memoryLedger:ledger(),plannedRoots:[],storeOptions:{tempParent:temp()},...(eligible&&HELD!==undefined?{[HELD]:true}:{})});}
  catch(error){fs.closeSync(fd);throw error;}
  return {r,fd,backing:entityRuntime(r.state)?.eventPayloads,close(){try{r.recordView?.close();}finally{fs.closeSync(fd);}}};
}
function failure(file,options){let o;try{o=open(file,options);}catch(error){return error;}o.close();return undefined;}

// ---- call-through wrappers on the eligible backing class and the shared reader (a row sets hooks, reset() clears them) ----
let hooks={};
const P=Eligible.prototype,ORIGINAL={};
for(const name of ['offer','append','commit','discard','registerHash','registerPosition']){ORIGINAL[name]=P[name];P[name]=function(...args){const h=hooks[name];return h?h.call(this,ORIGINAL[name],args):ORIGINAL[name].apply(this,args);};}
const R=AuthenticatedEventReader.prototype,READER={setReadBoundary:R.setReadBoundary,publishProvisional:R.publishProvisional};
for(const name of Object.keys(READER)){R[name]=function(...args){const h=hooks['reader.'+name];return h?h.call(this,READER[name],args):READER[name].apply(this,args);};}
// ---- descriptor faults on the held descriptor only, through node:fs's own exports (no seam key) ----
const realFstat=fs.fstatSync,realRead=fs.readSync;let fstatFault,readFault,heldReads=[];
fs.fstatSync=function(fd,options){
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
const reset=()=>{hooks={};fstatFault=undefined;readFault=undefined;heldReads=[];};

import {replay} from '../src/replay.ts';
import * as signer from '../src/signer.ts';
import {keyPairFromPrivateKey} from '../src/crypto/suites.ts';
import * as tp from '../src/transparency/index.ts';

/** Every event read back in one read scope, twice (the first read of each is a cold load, the second a hit), as canonical
 * text, with the held reads the scope made. */
function readBack(o){
  heldFd=o.fd;heldReads=[];
  const out=o.r.withRead(()=>{const s=o.r.state,n=s.events.length,cold=[],hit=[];for(let p=0;p<n;p++)cold.push(canonicalEncode(s.events[p]));for(let p=0;p<n;p++)hit.push(canonicalEncode(s.events[p]));
    return {cold,hit,frozen:Array.from({length:n},(_,p)=>Object.isFrozen(s.events[p])),head:JSON.stringify(s.head),root:s.stateRoots[n-1],hashes:Array.from({length:n},(_,p)=>s.eventHistoryHashes[p])};});
  return {...out,heldReads:heldReads.length};
}
test('N1 lines not in canonical form: every event read back cold from the held line, and again on a hit, is byte-identical to the spool route\'s and to the fixture; same hashes, head and root',()=>{
  reset();const events=fixture('budget-set-v2'),file=historyFile(events,looseRow),text=fs.readFileSync(file,'utf8');
  assert.ok(text.includes('\t')&&text.includes(BS+'u0061')&&text.includes(BS+'/')&&text.startsWith('{\t"recordH'),'precondition: reordered members, whitespace and escapes');
  const on=open(file),off=open(file,{eligible:false});
  try{
    const a=readBack(on),b=readBack(off);
    assert.equal(on.backing.constructor.name,'HeldEventBacking','got '+on.backing.constructor.name);
    assert.ok(a.heldReads>=events.length,'each event was read back from the held history: '+a.heldReads+' held reads');
    assert.equal(b.heldReads,0,'the spool route never reads the held history after the scan');
    assert.deepEqual(a.cold,events.map(e=>canonicalEncode(e)),'cold loads equal the fixture');
    assert.deepEqual({...a,heldReads:0},{...b,heldReads:0},'held route equals the spool route (the head class), cold and on a hit');
    assert.deepEqual(a.hit,a.cold);assert.ok(a.frozen.every(Boolean),'immutable events');
  }finally{on.close();off.close();}
});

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
let witnessed;const witness=async()=>witnessed??=await witnessedEvents();

test('N1 an event that re-reads an earlier event (WITNESSES_BOUND compares the genesis it reads back): on a loose history the genesis is read back from its held line and the replay accepts as the spool route does',async()=>{
  const {events,position}=await witness(),file=historyFile(events,looseRow),[g0,g1]=lineRanges(file)[0];
  reset();const on=open(file),replayReads=heldReads;reset();const off=open(file,{eligible:false}),spoolReads=heldReads;
  try{
    const coldGenesis=([at,length])=>at===g0&&length===g1-g0;
    assert.ok(replayReads.some(coldGenesis),'the held route read the genesis line back during the replay: '+JSON.stringify(replayReads));
    assert.ok(!spoolReads.some(coldGenesis),'the spool route did not');
    const view=o=>o.r.withRead(()=>JSON.stringify({bound:o.r.state.boundWitnesses,head:o.r.state.head,root:o.r.state.stateRoots[position]}));
    assert.equal(view(on),view(off));
    assert.equal(on.r.withRead(()=>on.r.state.boundWitnesses[0].registration.index),0);
  }finally{reset();on.close();off.close();}
});

test('C2/N2 a held line changed in place after the scan, the stat fields unchanged: its cold load is the reader\'s HISTORY_CONFLICT at that position (the saved F4 failure)',()=>{
  reset();const events=fixture('budget-set-v2'),k=4,file=historyFile(events,looseRow),[a,b]=lineRanges(file)[k];
  const o=open(file);
  try{
    const f=readFault={at:a+Math.floor((b-a)/2),xor:1,when:()=>true};
    let value,error;try{value=o.r.withRead(()=>o.r.state.events[k]);}catch(e){error=e;}
    readFault=undefined;
    assert.ok(error!==undefined,'the cold load of '+k+' is refused: got '+(value===undefined?'nothing':'the value'));
    assert.ok((f.fired??0)>0,'the changed bytes were read');
    assert.deepEqual(tuple(error),{name:'EngineError',code:'HISTORY_CONFLICT',message:'history changed during run',detail:{reason:'CHANGED_DURING_RUN',position:k}});
    assert.equal(o.backing.sourceFailure?.value,error,'kept as the saved source failure');
  }finally{reset();o.close();}
});

test('C2/N2 during the replay: the genesis line changed in place after the scan read it (stat unchanged) is refused at the genesis re-read, HISTORY_CONFLICT at position 0, although state.ts:1219 swallows it',async()=>{
  const {events}=await witness(),file=historyFile(events,looseRow),[a,b]=lineRanges(file)[0];
  reset();let scanned=false;hooks={offer(o,args){if(args[0]===1)scanned=true;return o.apply(this,args);}};
  const f=readFault={at:a+Math.floor((b-a)/2),xor:1,when:()=>scanned};
  let error;try{error=failure(file);}finally{reset();}
  assert.ok((f.fired??0)>0,'the genesis line was read back after the scan');
  assert.deepEqual(tuple(error),{name:'EngineError',code:'HISTORY_CONFLICT',message:'history changed during run',detail:{reason:'CHANGED_DURING_RUN',position:0}},'got '+described(error));
});

test('C1/refusal text: a held history written in place after the scan (its stat fields move) is "history changed during run" with no position at the next access',()=>{
  reset();const events=fixture('budget-set-v2'),k=4,file=historyFile(events),[a]=lineRanges(file)[k];
  const o=open(file);
  try{
    const before=realFstat(o.fd,{bigint:true}),w=fs.openSync(file,'r+'),one=Buffer.alloc(1);
    try{for(let i=0;i<50;i++){realRead(w,one,0,1,a);fs.writeSync(w,one,0,1,a);const now=realFstat(o.fd,{bigint:true});if(now.ctimeNs!==before.ctimeNs||now.mtimeNs!==before.mtimeNs)break;Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,10);}}finally{fs.closeSync(w);}
    const after=realFstat(o.fd,{bigint:true});assert.ok(after.size===before.size&&(after.ctimeNs!==before.ctimeNs||after.mtimeNs!==before.mtimeNs),'precondition: the same bytes and length, only the stat fields moved');
    let value,error;try{value=o.r.withRead(()=>o.r.state.events[k]);}catch(e){error=e;}
    assert.deepEqual(tuple(error),{name:'EngineError',code:'HISTORY_CONFLICT',message:'history changed during run',detail:{reason:'CHANGED_DURING_RUN'}},'got '+(error===undefined?(value===undefined?'nothing':'the value'):described(error)));
    assert.equal(o.backing.sourceFailure?.value,error);
  }finally{reset();o.close();}
});

test('C1/refusal text: a stat failure of the held descriptor at a later read is "cannot read history" (READ_UNAVAILABLE, no reason, no position)',()=>{
  reset();const events=fixture('budget-set-v2'),k=4,file=historyFile(events);
  const o=open(file);
  try{
    const f=fstatFault={fail:true,once:true,when:()=>true};
    let value,error;try{value=o.r.withRead(()=>o.r.state.events[k]);}catch(e){error=e;}
    assert.ok((f.fired??0)>0,'the held descriptor was checked');
    assert.deepEqual(tuple(error),{name:'EngineError',code:'READ_UNAVAILABLE',message:'cannot read history',detail:undefined},'got '+(error===undefined?(value===undefined?'nothing':'the value'):described(error)));
    assert.equal(o.backing.sourceFailure?.value,error);
  }finally{reset();o.close();}
});
