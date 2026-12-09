// MEM-01 3C commit C2 (PSEUDOCODE-06 C2 and the cold load of C3; RULINGS-07 F4 and Blind-8; TESTS-06 C2, C4 in part, C7):
// the held driver's ELIGIBLE event backing. On the eligible route (the facts bridge's private bit on the three commands'
// stage-3A ledger) the runtime holds HeldEventBacking: no spool file is opened or written; append binds the offered line
// (it requires the driver's offer for the next position and the installed hasher at p+1, takes the canonical line length
// from the hasher, and computes the expected record hash itself with hash.ts recordHash), publishes the provisional row at the
// line's held offset with that hash on the one reader, and keeps the pending binding; registerHash must equal that hash;
// registerPosition is once only; commit moves the committed end and the read boundary to the line's end; discard restores
// the boundary. Every committed event is read back from the held descriptor, checked against its row, after stableHeld().
// A held source failure (its identity check, a stat failure) is the saved F4 failure: it is the error the replay throws.
// Faults are made here by wrapping methods of the classes under test and node:fs's own fstatSync/readSync for the held
// descriptor only (no seam key: C4 adds them).
// Contrast (the parent, 8614fb8a, the files copied into a parent tree): the private bit does not exist, the eligible route is
// the spool route, and each row fails on its own assertion (the backing class, the spool bytes, the offsets and hashes of the
// provisional rows, an unoffered append accepted, a duplicate id registration accepted, a boundary fault that leaves the
// committed line unreadable, a provisional event left visible after AFTER_PUSH, a passing replay under a held source fault).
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
import {EntityRuntime} from '../src/entity-runtime.ts';
import {openHeldHistoryFacts} from '../src/history-facts-held-owner.ts';
import {openHistoryStore} from '../src/store.ts';
import {createLocalDomain,createLocalOwner,openLocalOwner} from '../src/owner.ts';
import {loadOwnerKeyFile,ownerKeyPathFor} from '../src/signer.ts';
import {anchorHead,localAnchorLog,anchorsPathFor} from '../src/anchor.ts';

const rowOf=row=>({recordHash:row.recordHash,offset:row.offset,typeCode:row.typeCode,timestamp:row.timestamp,eventLeaf:row.eventLeaf,id:row.idFingerprint.toString('hex')});
const snapshotOf=o=>o.r.withRead(()=>{const s=o.r.state,n=s.events.length;return JSON.stringify({head:s.head,root:s.stateRoots[n-1],hashes:Array.from({length:n},(_,p)=>s.eventHistoryHashes[p]),events:Array.from({length:n},(_,p)=>canonicalEncode(s.events[p]))});});

test('C2 eligible route: the held backing, no spool file opened or written (zero spool bytes), the same committed rows, events and roots as the spool route',()=>{
  reset();const events=fixture('budget-set-v2'),file=historyFile(events),canonicalFile=fs.statSync(file).size===spoolLineBytes(events);
  const on=open(file),off=open(file,{eligible:false});
  try{
    const a=on.backing,b=off.backing;
    assert.equal(a.constructor.name,'HeldEventBacking','the eligible route holds the held backing: got '+a.constructor.name);
    assert.equal(b.constructor.name,'IndexedEventBacking','without the private bit the spool backing, as before');
    const ma=a.metrics(),mb=b.metrics();
    assert.equal(mb.spoolBytes,spoolLineBytes(events),'the spool route writes every canonical line');
    assert.equal(ma.spoolBytes,0,'zero spool bytes on the eligible route');
    assert.deepEqual([...a.workFiles()].map(f=>({length:f.length,seal:f.sealState()})),[{length:0,seal:{mode:'APPEND',length:0,digest:sha256('')}}],'its one work file is the unopened, empty spool');
    const wa=on.r.workFileInputs(),wb=off.r.workFileInputs();
    assert.equal(wb.values.workFileLength-wa.values.workFileLength,mb.spoolBytes,"the ledger's census: exactly the spool's bytes fewer");
    assert.equal(wb.openedFiles-wa.openedFiles,1,'one opened file fewer');
    assert.equal(wa.activeFileInstances,wb.activeFileInstances,'the unopened spool is still one registered owner file');
    assert.deepEqual({committed:ma.committedEvents,appends:ma.appends,readerEpochs:ma.readerEpochs,provisional:ma.provisionalEvents},{committed:events.length,appends:events.length,readerEpochs:1,provisional:0},"one reader for the run (MEM-01 3C C3; one reader per append at C2)");
    for(let p=0;p<events.length;p++){const x=rowOf(a.table.get(p)),y=rowOf(b.table.get(p));if(!canonicalFile){delete x.offset;delete y.offset;}assert.deepEqual(x,y,'row '+p);}
    assert.equal(snapshotOf(on),snapshotOf(off),'the same events (read back cold from the held history), hashes, head and root');
    assert.ok(a.metrics().eventRereads>0,'the read-back went through the held reader');
  }finally{on.close();off.close();}
});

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
test('C2 the three commands\' bridge (openHeldHistoryFacts on a stage-3A ledger, as the gateway opens it) holds the held backing: every append is the held one, no spool, and the owner still seals',async()=>{
  reset();const file=await pinnedHistory(),lines=fs.readFileSync(file,'utf8').split('\n').filter(Boolean).length,l=new OwnerMemoryLedger({stage3A:true}),names=[];
  const fd=fs.openSync(file,'r'),afd=fs.openSync(file+'.anchors','r');heldFd=fd;
  try{
    hooks={append(o,a){names.push(this.constructor.name);return o.apply(this,a);}};
    let f;try{f=openHeldHistoryFacts({history:{fd,size:fs.fstatSync(fd).size},companions:{anchors:{fd:afd,size:fs.fstatSync(afd).size,label:file+'.anchors'},pin:{bytes:fs.readFileSync(file+'.head'),label:file+'.head'}},witness:false},{workParent:temp(),memoryLedger:l});}finally{reset();}
    try{
      assert.deepEqual(names,Array(lines).fill('HeldEventBacking'),'every append on the bridge is the held backing\'s');
      heldFd=fd;heldReads=[];assert.equal(f.identity().events,lines);f.capacity();f.dutySummary();f.memoryInputs();
    }finally{f.close();}
    l.close();assert.deepEqual({disposition:l.closeOutcome().disposition,...l.sealOutcome()},{disposition:'ELIGIBLE',eligible:true,seal:'SEALED'});
  }finally{fs.closeSync(fd);fs.closeSync(afd);}
});

test('C2 offer, append, commit: each line is offered with its held byte range; the provisional row is published at that offset with the independent expected record hash; commit moves the read boundary to the line\'s end',()=>{
  reset();const events=fixture('budget-set-v2'),file=historyFile(events,looseRow),ranges=lineRanges(file),seen=[];
  assert.notEqual(fs.statSync(file).size,spoolLineBytes(events),'precondition: the held lines are not the canonical lines, so held and spool offsets differ');
  hooks={
    offer(o,a){seen.push(['offer',...a]);return o.apply(this,a);},
    commit(o,a){seen.push(['commit',this.table.length,this.constructor.name]);return o.apply(this,a);},
    'reader.setReadBoundary'(o,a){seen.push(['boundary',a[0]]);return o.apply(this,a);},
    'reader.publishProvisional'(o,a){seen.push(['provisional',this.table.length,a[1].offset,a[1].recordHash]);return o.apply(this,a);},
  };
  let o;try{o=open(file);}finally{reset();}
  try{assert.equal(o.r.scan.lineCount,events.length);}finally{o.close();}
  const expected=[];let previous=null;
  ranges.forEach(([a,b],p)=>{const h=recordHash(previous,events[p],p);expected.push(['offer',p,a,b],['boundary',a],['provisional',p,a,h],['commit',p,'HeldEventBacking'],['boundary',b]);previous=h;});
  assert.deepEqual(seen,expected);
});

test('C2 append requires the driver\'s offer for the next position: an append with no offer is FACTS_UNAVAILABLE with no position, and nothing commits at or after k',()=>{
  reset();const events=fixture('budget-set-v2'),k=3,file=historyFile(events),committed=[];
  hooks={offer(o,a){if(a[0]===k)return;return o.apply(this,a);},commit(o,a){committed.push(this.table.length);return o.apply(this,a);}};
  let error;try{error=failure(file);}finally{reset();}
  assert.deepEqual(outcome(()=>{throw error;}),FA,'got '+described(error));
  assert.deepEqual(committed,Array.from({length:k},(_,p)=>p));
});

const runtimeBegin=EntityRuntime.prototype.begin;let lastRuntime;
EntityRuntime.prototype.begin=function(...args){lastRuntime=this;return runtimeBegin.apply(this,args);};
after(()=>{EntityRuntime.prototype.begin=runtimeBegin;});
test('C2 append binds the installed hasher: its count must be p+1 and its last event length positive; otherwise FACTS_UNAVAILABLE and nothing changes',()=>{
  reset();const events=fixture('budget-set-v2'),k=3,file=historyFile(events),rows=[];
  hooks={append(o,a){
    if(this.table.length!==k||rows.length!==0)return o.apply(this,a);
    const state=lastRuntime.state,real=state.hasher;
    for(const [label,fake] of [['count p',{count:k,lastEventBytes:real.lastEventBytes}],['count p+2',{count:k+2,lastEventBytes:real.lastEventBytes}],['no length',{count:k+1,lastEventBytes:0}]]){
      state.hasher=fake;try{rows.push([label,outcome(()=>o.apply(this,a)),this.length,this.hasProvisional,this.metrics().appends]);}finally{state.hasher=real;}
    }
    return o.apply(this,a);
  }};
  let error;try{error=failure(file);}finally{reset();}
  assert.deepEqual(rows,[['count p',FA,k,false,k],['count p+2',FA,k,false,k],['no length',FA,k,false,k]]);
  assert.equal(error,undefined,'the replay completes after the refused appends: got '+described(error));
});

test('C7 the held backing\'s offers: a gap, a wrong position, a start off the committed end, an empty range, an end past the held size and a non-integer are FACTS_UNAVAILABLE and change nothing; a second offer is refused',()=>{
  for(const k of [0,3]){
    reset();const events=fixture('budget-set-v2'),file=historyFile(events),size=fs.statSync(file).size,[a,b]=lineRanges(file)[k],rows=[];
    hooks={offer(o,args){
      if(args[0]!==k||rows.length!==0)return o.apply(this,args);
      rows.push(this.constructor.name);
      for(const row of [[k+1,a,b],...(k>0?[[k-1,a,b]]:[]),[k,a+1,b],[k,a,a],[k,a,size+1],[k,a+0.5,b],[k,a,b+0.5]])rows.push([row,outcome(()=>o.apply(this,row))]);
      o.apply(this,args);rows.push([args,outcome(()=>o.apply(this,args))]);
    }};
    let error;try{error=failure(file);}finally{reset();}
    assert.equal(error,undefined,'at '+k+': the replay completes after the refused offers: got '+described(error));
    assert.deepEqual(rows,['HeldEventBacking',...[[k+1,a,b],...(k>0?[[k-1,a,b]]:[]),[k,a+1,b],[k,a,a],[k,a,size+1],[k,a+0.5,b],[k,a,b+0.5]].map(row=>[row,FA]),[[k,a,b],FA]],'at '+k);
  }
});

/** After the runtime's discard at k: what the backing shows (TESTS-06 C7's expected state). */
function afterDiscard(backing,events,k,[a,b]){
  return {provisional:backing.hasProvisional,length:backing.length,committed:backing.table.length,spoolBytes:backing.metrics().spoolBytes,
    eventAtK:outcome(()=>{if(backing.get(k)!==undefined)throw new Error('the discarded event is still visible');}),
    eventBefore:(()=>{try{return canonicalEncode(backing.get(k-1))===canonicalEncode(events[k-1])?'same':'different';}catch(error){return outcome(()=>{throw error;});}})(),
    nextOffer:outcome(()=>ORIGINAL.offer.call(backing,k,a,b))};
}
for(const [label,arm] of [
  ['a failure while the reader\'s boundary is set at the append (before it takes effect)','reader.setReadBoundary'],
  ["a failure right after the provisional row is published ('AFTER_PUSH')",'reader.publishProvisional'],
])test('C2/C7 provisional publication is exception-safe: '+label+' stays primary; nothing is published, the committed line stays readable, the next offer starts at the committed end',()=>{
  reset();const events=fixture('budget-set-v2'),k=6,file=historyFile(events,looseRow),range=lineRanges(file)[k],fault=new Error(arm==='reader.publishProvisional'?'AFTER_PUSH':'BOUNDARY_FAULT');
  let inAppend=false,armed=true,seen;
  hooks={
    append(o,a){inAppend=true;try{return o.apply(this,a);}finally{inAppend=false;}},
    'reader.setReadBoundary'(o,a){if(armed&&arm==='reader.setReadBoundary'&&inAppend&&this.table.length===k){armed=false;throw fault;}return o.apply(this,a);},
    'reader.publishProvisional'(o,a){o.apply(this,a);if(armed&&arm==='reader.publishProvisional'&&this.table.length===k){armed=false;throw fault;}},
    discard(o,a){o.apply(this,a);if(seen===undefined&&this.table.length===k){seen=afterDiscard(this,events,k,range);}},
  };
  let error;try{error=failure(file);}finally{reset();}
  assert.equal(error,fault,'the fault is primary: got '+described(error));
  assert.deepEqual(seen,{provisional:false,length:k,committed:k,spoolBytes:0,eventAtK:'ok',eventBefore:'same',nextOffer:'ok'});
});

test('C2/C4 the expected record hash is append\'s own: a registerHash argument that differs from it is FACTS_UNAVAILABLE before the id registration or the commit; the valid triple passes',()=>{
  const events=fixture('budget-set-v2'),k=4,file=historyFile(events);
  for(const flip of [false,true]){
    reset();const calls=[];
    hooks={
      registerHash(o,a){if(this.table.length!==k)return o.apply(this,a);calls.push(['hash',this.constructor.name]);const h=a[0];return o.call(this,flip?h.slice(0,-1)+(h.endsWith('0')?'1':'0'):h);},
      registerPosition(o,a){if(this.table.length===k)calls.push(['position']);return o.apply(this,a);},
      commit(o,a){if(this.table.length===k)calls.push(['commit']);return o.apply(this,a);},
    };
    let error;try{error=failure(file);}finally{reset();}
    if(!flip){assert.equal(error,undefined,'control: '+described(error));assert.deepEqual(calls,[['hash','HeldEventBacking'],['position'],['commit']]);continue;}
    assert.deepEqual(calls,[['hash','HeldEventBacking']],'refused at registerHash: no id registration, no commit');
    assert.deepEqual(outcome(()=>{throw error;}),FA,'FACTS_UNAVAILABLE with no position: got '+described(error));
  }
});

test('C2/C4 registerPosition on the held backing: a wrong id is FACTS_UNAVAILABLE, and the registration is once only',()=>{
  reset();const events=fixture('budget-set-v2'),k=2,file=historyFile(events),rows=[];
  hooks={registerPosition(o,a){
    if(this.table.length!==k||rows.length!==0)return o.apply(this,a);
    rows.push(['wrong id',outcome(()=>o.call(this,a[0]+'x',a[1]))]);o.apply(this,a);rows.push(['again',outcome(()=>o.apply(this,a))]);
  }};
  let error;try{error=failure(file);}finally{reset();}
  assert.deepEqual(rows,[['wrong id',FA],['again',FA]]);
  assert.equal(error,undefined,'the replay completes: got '+described(error));
});

// ---- F4 on the held descriptor (TESTS-06 C3 with the held source) ----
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
const inGenesisComparison=()=>/\bapplyWitnessesBound\b/.test(new Error().stack??'');
const runtimeReject=EntityRuntime.prototype.reject;let rejects;
EntityRuntime.prototype.reject=function(...args){const row={fatal:args[0]??true,runtime:this};rejects?.push(row);try{return runtimeReject.apply(this,args);}catch(error){row.threw=error;throw error;}};
after(()=>{EntityRuntime.prototype.reject=runtimeReject;});

test('C3/F4 held source: a changed held identity inside the genesis comparison (state.ts:1219 swallows it) is the replay\'s refusal, "history changed during run" with no position, and the rejection is fatal',async()=>{
  const {events,position}=await witnessedEvents(),file=historyFile(events,looseRow);
  reset();{const o=open(file);try{assert.equal(o.r.withRead(()=>o.r.state.boundWitnesses[0].registration.index),0,'control: the registration verifies against the genesis read back from the held history');}finally{o.close();}}
  const limit=Error.stackTraceLimit;Error.stackTraceLimit=Infinity;let backing,error,f;
  try{
    reset();rejects=[];hooks={offer(o,a){backing=this;return o.apply(this,a);}};f=fstatFault={when:inGenesisComparison};
    error=failure(file);
  }finally{Error.stackTraceLimit=limit;reset();}
  const log=rejects;rejects=undefined;
  assert.ok((f.fired??0)>0,'the held identity changed inside the genesis comparison');
  assert.deepEqual(tuple(error),{name:'EngineError',code:'HISTORY_CONFLICT',message:'history changed during run',detail:{reason:'CHANGED_DURING_RUN'}},'got '+described(error));
  assert.equal(error,backing.sourceFailure?.value,'the saved held source failure is the error the replay throws');
  assert.deepEqual(log.map(row=>({fatal:row.fatal,threw:row.threw===error})),[{fatal:false,threw:true},{fatal:true,threw:true}]);
  assert.equal(log[0].runtime.acceptedEvents,position);assert.equal(log[0].runtime.stopped,true);
});

test('C3/F4 held source: a stat failure of the held descriptor at an append is "cannot read history" (READ_UNAVAILABLE, no reason, no position); nothing commits at or after k',()=>{
  reset();const events=fixture('budget-set-v2'),k=5,file=historyFile(events),committed=[];
  hooks={append(o,a){if(this.table.length===k)fstatFault={fail:true,once:true,when:()=>true};return o.apply(this,a);},commit(o,a){const p=this.table.length;o.apply(this,a);committed.push(p);}};
  let error;try{error=failure(file);}finally{reset();}
  assert.deepEqual(tuple(error),{name:'EngineError',code:'READ_UNAVAILABLE',message:'cannot read history',detail:undefined},'got '+described(error));
  assert.deepEqual(committed,Array.from({length:k},(_,p)=>p));
});
