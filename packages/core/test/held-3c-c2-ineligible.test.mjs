// MEM-01 3C commit C2, READINESS-01 3C-1 row N3 (RULINGS-07 Blind-8: feature off equals head): every route that is not the
// eligible one keeps the spool backing class (indexed-event-backing.ts, not changed by C2) and its behavior: the spool bytes
// (every accepted event's canonical store line), one reader epoch per append, the reader's own cache and eviction rule
// (s1/foundation.ts AuthenticatedEventReader, not changed by C2), and every metric. Routes: the held driver without the
// private bit; the private bit on an option-off ledger; a session (session-loaded-replay) and its later write; the core
// facts owner on an option-off ledger; a runtime no held driver built; the ordinary store (no event backing at all).
// The differential against the head class: each route's metrics are printed as one diagnostic line ("N3 <route> <json>"),
// and this file runs on the parent tree (8614fb8a) too; the two runs' lines are compared byte for byte in the receipts.
// These are parity rows: they pass on both trees.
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

import {applyEvent} from '../src/replay.ts';
import {createOrdinaryReplayState} from '../src/state.ts';
import {installEntityRuntime} from '../src/entity-runtime.ts';
import {openSessionLoadedReplay} from '../src/session-loaded-replay.ts';
import {openHeldHistoryFacts} from '../src/history-facts-held-owner.ts';
import {openHistoryStore} from '../src/store.ts';
import {createLocalDomain,createLocalOwner,openLocalOwner} from '../src/owner.ts';
import {loadOwnerKeyFile,ownerKeyPathFor} from '../src/signer.ts';
import {anchorHead,localAnchorLog,anchorsPathFor} from '../src/anchor.ts';
let tick=1000;const now=()=>++tick;
/** A pinned, anchored format-2 history written by the local owner (as the seal tests write one). */
async function pinnedHistory(){
  const historyFile=path.join(temp(),'history.jsonl'),config={historyFile,owner:'owner',controller:'controller',now,witness:false,domain:createLocalDomain()};
  const owner=await createLocalOwner(config);for(let i=0;i<5;i++)await owner.createAgent({id:'agent:'+i});await owner.flush();owner.close();
  const key=loadOwnerKeyFile(ownerKeyPathFor(historyFile)),store=openHistoryStore(historyFile,{signer:key});
  await anchorHead(store,key,localAnchorLog(anchorsPathFor(historyFile)),{id:'event:anchor:1',anchoredAt:now()});store.close();
  const again=openLocalOwner(config);await again.createAgent({id:'agent:after-anchor'});await again.flush();again.close();
  return historyFile;
}
let pinned;const pinnedFile=async()=>pinned??=await pinnedHistory();
/** The core facts owner over a pinned history (its anchors and pin as companions). */
export function openFacts(historyFile,ledger){
  const fd=fs.openSync(historyFile,'r'),afd=fs.openSync(historyFile+'.anchors','r'),descriptors=()=>{fs.closeSync(fd);fs.closeSync(afd);};
  let o;try{o=openHeldHistoryFacts({history:{fd,size:fs.fstatSync(fd).size},companions:{anchors:{fd:afd,size:fs.fstatSync(afd).size,label:historyFile+'.anchors'},pin:{bytes:fs.readFileSync(historyFile+'.head'),label:historyFile+'.head'}},witness:false},{workParent:temp(),...(ledger===undefined?{}:{memoryLedger:ledger})});}
  catch(error){descriptors();throw error;}
  return {o,close(){try{o.close();}finally{descriptors();}}};
}

const appends={spool:0,held:0};
const spoolAppend=IndexedEventBacking.prototype.append;IndexedEventBacking.prototype.append=function(...a){appends.spool++;return spoolAppend.apply(this,a);};
after(()=>{IndexedEventBacking.prototype.append=spoolAppend;});
const heldAppend=held?.HeldEventBacking.prototype.append;
if(held!==undefined){held.HeldEventBacking.prototype.append=function(...a){appends.held++;return heldAppend.apply(this,a);};after(()=>{held.HeldEventBacking.prototype.append=heldAppend;});}
const count=fn=>{appends.spool=0;appends.held=0;const value=fn();return {value,appends:{...appends}};};
const events=fixture('budget-set-v2');
/** The head class's expectations for a spool that holds these events. */
function assertSpool(backing,list,label){
  assert.equal(backing.constructor,IndexedEventBacking,label+': the spool backing class');
  const m=backing.metrics();
  assert.equal(m.spoolBytes,spoolLineBytes(list),label+': every canonical line spooled');
  assert.deepEqual({committed:m.committedEvents,appends:m.appends,readerEpochs:m.readerEpochs,provisional:m.provisionalEvents,resident:m.residentWholePayloadArray},{committed:list.length,appends:list.length,readerEpochs:list.length,provisional:0,resident:false},label+': one reader epoch per append');
  assert.ok(m.cachedLineBytesPeak<=8_388_608&&m.cachedEventsPeak<=1024,label+': the reader cache within its head limits');
  return m;
}
for(const [route,make] of [
  ['held driver, no private bit (stage-3A ledger)',file=>open(file,{eligible:false})],
  ['held driver, private bit on an option-off ledger',file=>open(file,{ledger:()=>new OwnerMemoryLedger()})],
])test('N3 '+route+': the spool backing as before',t=>{
  for(const serialize of [JSON.stringify,looseRow]){
    reset();const file=historyFile(events,serialize),{value:o,appends:n}=count(()=>make(file));
    try{
      const m=assertSpool(o.backing,events,route);
      assert.deepEqual(n,{spool:events.length,held:0});
      heldFd=o.fd;heldReads=[];const back=o.r.withRead(()=>Array.from({length:events.length},(_,p)=>canonicalEncode(o.r.state.events[p])));
      assert.deepEqual(back,events.map(e=>canonicalEncode(e)));assert.equal(heldReads.length,0,'read back from the spool, never from the held history');
      t.diagnostic('N3 '+route+(serialize===looseRow?' loose':' canonical')+' '+JSON.stringify({metrics:m,after:o.backing.metrics(),workFiles:o.r.workFileInputs().values}));
    }finally{o.close();}
  }
});

// MR-145 (f20, the D7 reversal for library owners): with no ledger given the held driver builds a stage-3A ledger
// (replay-held-combined-owner.ts), so the private bit takes effect there. Until f20 this route was an N3 spool row; it is
// now the eligible route, with the same backing class, appends, read-back and metrics as the private bit on a caller's
// stage-3A ledger.
test('N3 (MR-145) held driver, private bit, no ledger given: the eligible route (the held backing), as on a stage-3A ledger',t=>{
  for(const serialize of [JSON.stringify,looseRow]){
    reset();const file=historyFile(events,serialize),{value:o,appends:n}=count(()=>open(file,{ledger:()=>undefined}));
    let reference;
    try{
      assert.equal(o.backing.constructor,Eligible,'the held backing class');
      assert.deepEqual(n,{spool:0,held:events.length});
      const opened=o.backing.metrics();
      const back=o.r.withRead(()=>Array.from({length:events.length},(_,p)=>canonicalEncode(o.r.state.events[p])));
      assert.deepEqual(back,events.map(e=>canonicalEncode(e)));
      reset();reference=open(file);
      assert.equal(reference.backing.constructor,Eligible,'precondition: the stage-3A reference is the eligible route');
      assert.deepEqual(opened,reference.backing.metrics(),'after the replay, the same metrics as the private bit on a stage-3A ledger');
      t.diagnostic('N3 no ledger given (MR-145)'+(serialize===looseRow?' loose':' canonical')+' '+JSON.stringify({metrics:opened,after:o.backing.metrics(),workFiles:o.r.workFileInputs().values}));
    }finally{try{o.close();}finally{reference?.close();}}
  }
});

test('N3 session (session-loaded-replay) and its later write: the spool backing, no offer for the write, one reader epoch per append',t=>{
  reset();const file=historyFile(events.slice(0,-1)),fd=fs.openSync(file,'r');
  let opened;try{opened=openSessionLoadedReplay(fd,{storeOptions:{tempParent:temp()}});}finally{fs.closeSync(fd);}
  assert.equal(opened.kind,'SESSION');const session=opened.replay;
  try{
    const {value:m,appends:n}=count(()=>session.withMutation(s=>{const result=applyEvent(s,events.at(-1));assert.equal(result.ok,true,result.reason);return assertSpool(entityRuntime(s).eventPayloads,events,'session');}));
    assert.deepEqual(n,{spool:1,held:0});
    t.diagnostic('N3 session '+JSON.stringify(m));
  }finally{session.close();}
});

// MR-145 (f20): the core facts owner with no ledger given builds a stage-3A ledger (history-facts-held-owner.ts), so the
// facts bridge's private bit takes effect: the held backing. The option-off row keeps the spool.
for(const [label,ledger,backing] of [['an option-off ledger',()=>new OwnerMemoryLedger(),'spool'],['no ledger given',()=>undefined,'held']])test('N3 the core facts owner on '+label+' (history-facts-held-owner through the facts bridge): the '+backing+' backing',async t=>{
  reset();const file=await pinnedFile(),lines=fs.readFileSync(file,'utf8').split('\n').filter(Boolean).length;
  const {value:f,appends:n}=count(()=>openFacts(file,ledger()));
  try {
    assert.deepEqual(n,backing==='spool'?{spool:lines,held:0}:{spool:0,held:lines});
    if(label==='no ledger given'){
      const memory=f.o.memory();
      assert.equal(memory.events,lines);
      assert.ok(memory.staging <= 3 * memory.largestBody,
        `default staging ${memory.staging} exceeds ${3 * memory.largestBody}`);
    }
    t.diagnostic('N3 facts '+label+' '+JSON.stringify(f.o.memoryInputs().values));
  } finally {f.close();}
});

test('N3 a runtime no held driver built (installEntityRuntime, then applyEvent): the spool backing as before',t=>{
  reset();const state=createOrdinaryReplayState('irontrellis-event/2');installEntityRuntime(state,{tempParent:temp()});
  const runtime=entityRuntime(state);
  try{
    const {appends:n}=count(()=>{for(const event of events){const r=applyEvent(state,event);assert.equal(r.ok,true,r.reason);}});
    assert.deepEqual(n,{spool:events.length,held:0});
    t.diagnostic('N3 runtime '+JSON.stringify(assertSpool(runtime.eventPayloads,events,'runtime')));
  }finally{runtime.close();}
});

test('N3 the ordinary store: no event backing of either kind',async()=>{
  reset();const file=await pinnedFile();
  const {value:store,appends:n}=count(()=>openHistoryStore(file));
  try{assert.deepEqual(n,{spool:0,held:0});}finally{store.close();}
});
