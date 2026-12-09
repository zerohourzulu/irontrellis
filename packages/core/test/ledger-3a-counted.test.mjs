// MEM-01 Stage 3A, commit "counted providers" (Builder's coding agent, 18 Nov 2026). 3A note 01, R09 and R10.
// R09 (PSEUDOCODE-06 A2 bullet 2; S3-03): eventTables (its table's counter), eventStaging (its own counter: coverage delta
//   and staged leaf in and out, commit, discard and close), the scan's buffers (a counted temporary, removed on every exit,
//   also when its entry or exit sample throws) and heldCompanionBytes (installed after population, moved on release) are
//   counted providers. R10 (RULINGS-07 blind 10): the anchored route's inspectAnchor provider has an exact counter that
//   moves when its block is replaced and when the snapshot closes; so does the anchored route's metadata work table
//   (inspectMetadata, found by this file's first row: a reader-less provider there disabled every skip of the route).
// The check (TESTS-06 A2, A7): at EVERY sample, every versioned provider whose yielded buffers (identity, order, byte
//   length) differ from what it yielded at the previous sample must show a different counter: the mutation is published and
//   the counter moved before any observer samples. Final totals alone cannot see a stale identity (control rows).
// The capture exit and its counters are 3A commit 10; this file covers the providers it depends on.
// 3A commit 11 (Coordinator correction, 18 Nov): these registrations are counted only on stage-3A ledgers, so the rows that
// need them use one; option-off ledgers register as before 3A (ledger-3a-option-off-walks.test.mjs).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {BackingVersion} from '../src/backing-version.ts';
import {dedicatedBuffer} from '../src/staging-buffer.ts';
import {openHeldHistoryFacts} from '../src/history-facts-held-owner.ts';
import {snapshotAnchorChunks} from '../src/history-facts-anchor-stream.ts';
import {IndexedEventBacking} from '../src/indexed-event-backing.ts';
import {replayHeldWithCombinedOwner} from '../src/replay-held-combined-owner.ts';
import {createOrdinaryReplayState} from '../src/state.ts';
import {FORMAT2,scanHistory} from '../src/s1/foundation.ts';
import {installEntityRuntime,entityRuntime} from '../src/entity-runtime.ts';
import {recordHash} from '../src/hash.ts';
import {STORE_LINE_VERSIONS} from '../src/store.ts';
import {createLocalDomain,createLocalOwner,openLocalOwner} from '../src/owner.ts';
import {openHistoryStore} from '../src/store.ts';
import {loadOwnerKeyFile,ownerKeyPathFor} from '../src/signer.ts';
import {anchorHead,localAnchorLog,anchorsPathFor} from '../src/anchor.ts';
import {LEDGER,setLedgerSeamsForTests} from '#test-seams';
import {tracked} from './support/tmp.mjs';

const here=path.dirname(fileURLToPath(import.meta.url)),root=path.resolve(here,'../../..');
const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-3a-counted-')));
const label=k=>typeof k==='symbol'?'temporary:'+k.description:String(k);
/** Records every registration; at every sample, checks each versioned provider against what it yielded at the previous
 * sample (the mutation seam). Counts the ledger's own enumerations of each provider. */
class Probe extends OwnerMemoryLedger{
  regs=new Map();samples=0;stale=[];
  registerVersioned(name,provider,version,line){this.regs.set(name,{name:label(name),version,counted:false,enumerations:0,last:undefined});return super.registerVersioned(name,provider,version,line);}
  registerCounted(name,...rest){const out=super.registerCounted(name,...rest);this.regs.get(name).counted=true;return out;}
  register(name,provider,line){const rec=this.regs.get(name)??{name:label(name),version:undefined,counted:false,enumerations:0,last:undefined};this.regs.set(name,rec);rec.provider=provider;rec.line=line;return super.register(name,()=>{rec.enumerations++;return provider();},line);}
  operandSlot(name,initial) {
    const before = new Set(this.regs.keys()), slot = super.operandSlot(name,initial);
    const keys = [...this.regs.keys()].filter(key => !before.has(key));
    assert.equal(keys.length,1);
    const close = slot.close;
    slot.close = () => { close(); this.regs.delete(keys[0]); };
    return slot;
  }
  sample(){this.check();return super.sample();}
  check(){this.samples++;for(const rec of this.regs.values()){if(rec.version===undefined)continue;const v=rec.version(),ids=[];for(const x of rec.provider())ids.push(x.buffer);const lens=ids.map(b=>b.byteLength),last=rec.last;
    if(last!==undefined&&last.v===v&&(ids.length!==last.ids.length||ids.some((b,i)=>b!==last.ids[i]||lens[i]!==last.lens[i])))this.stale.push(rec.name+' at sample '+this.samples);rec.last={v,ids,lens};}}
  find(pattern){return [...this.regs.values()].filter(r=>typeof pattern==='string'?r.name===pattern:pattern.test(r.name));}
}
/** A ledger built with the dense audit forced to the given value (the run-wide switch restored after construction). */
function withDense(dense,make){const saved={...LEDGER};setLedgerSeamsForTests({...saved,denseAudit:dense});try{return make();}finally{setLedgerSeamsForTests(saved);}}

// ---- Fixtures: a format-2 held history with a signed anchor log (as ledger-3a-close), and the budget conformance history ----
let tick=1000;const now=()=>++tick;
async function signedAnchorHistory(){
  const historyFile=path.join(temp(),'history.jsonl');
  const config={historyFile,owner:'owner',controller:'controller',now,witness:false,domain:createLocalDomain()};
  const owner=await createLocalOwner(config);for(let i=0;i<5;i++)await owner.createAgent({id:'agent:'+i});await owner.flush();owner.close();
  const key=loadOwnerKeyFile(ownerKeyPathFor(historyFile)),store=openHistoryStore(historyFile,{signer:key});
  await anchorHead(store,key,localAnchorLog(anchorsPathFor(historyFile)),{id:'event:anchor:1',anchoredAt:now()});store.close();
  const again=openLocalOwner(config);await again.createAgent({id:'agent:after-anchor'});await again.flush();again.close();
  return historyFile;
}
function openFacts(historyFile,ledger){
  const fd=fs.openSync(historyFile,'r'),afd=fs.openSync(historyFile+'.anchors','r'),descriptors=()=>{fs.closeSync(fd);fs.closeSync(afd);};
  let o;try{o=openHeldHistoryFacts({history:{fd,size:fs.fstatSync(fd).size},companions:{anchors:{fd:afd,size:fs.fstatSync(afd).size,label:historyFile+'.anchors'},pin:{bytes:fs.readFileSync(historyFile+'.head'),label:historyFile+'.head'}},witness:false},{workParent:temp(),memoryLedger:ledger});}
  catch(error){descriptors();throw error;}
  return {o,close(){try{o.close();}finally{descriptors();}}};
}
function budgetHistory(){
  const events=JSON.parse(fs.readFileSync(path.join(root,'conformance/v2-regenerated/histories/budget-set-v2.json'),'utf8'));
  let previousHash=null;const file=path.join(temp(),'budget.jsonl');
  fs.writeFileSync(file,events.map((event,position)=>{const next=recordHash(previousHash,event,position);const row={version:STORE_LINE_VERSIONS['irontrellis-event/2'],previousHash,event,recordHash:next};previousHash=next;return JSON.stringify(row);}).join('\n')+'\n');
  return {file,events};
}
const CONVERTED=['eventTables','eventStaging','heldCompanionBytes',/^inspectAnchor:/,/^inspectMetadata:/,'temporary:counted query'];
function heldRun(l){const f=openFacts(globalThis.__h,l);try{f.o.identity();f.o.capacity();f.o.dutySummary();f.o.memoryInputs();}finally{f.close();}l.close();}
test.before(async()=>{globalThis.__h=await signedAnchorHistory();});

test('A2 providers (R09, R10): a real stage-3A held format-2 replay with a signed anchor log: at every sample no counted provider shows a changed buffer set under an unchanged counter',()=>{
  const l=withDense(false,()=>new Probe({stage3A:true}));heldRun(l);
  assert.ok(l.samples>200,'samples '+l.samples);
  assert.deepEqual(l.stale,[],'a provider changed its buffers without moving its counter before a sample');
  for(const name of CONVERTED){const found=l.find(name);assert.ok(found.length>=1,label(name)+' was registered');for(const rec of found)assert.equal(rec.counted,true,rec.name+' is counted');}
  const scan=l.find('temporary:counted query');assert.equal(scan.length,1,'one counted temporary: the scan');assert.equal(scan[0].line,'buffers');
  const plain=[...l.regs.values()].filter(r=>r.version===undefined).map(r=>r.name);assert.deepEqual(plain,[],'no reader-less provider on the three-command route');
});
test('A2 providers (R09, R10): while unchanged, the converted providers are skipped (enumerated far less often than sampled)',t=>{
  const l=withDense(false,()=>new Probe({stage3A:true}));heldRun(l);
  const rows=CONVERTED.flatMap(n=>l.find(n)).map(r=>[r.name,r.enumerations]);t.diagnostic('samples '+l.samples+'; enumerations '+JSON.stringify(rows));
  for(const [name,n] of rows)assert.ok(n*4<l.samples,name+' enumerated '+n+' times in '+l.samples+' samples');
});
test('A2 providers under the dense audit: every skip is checked against its reader and the whole held run passes (no OWNER_LEDGER_AUDIT_MISMATCH)',()=>{
  const l=withDense(true,()=>new Probe({stage3A:true}));heldRun(l);assert.deepEqual(l.stale,[]);assert.equal(l.closeOutcome().disposition,'ELIGIBLE');
});

test('A2 eventStaging (R09): leaf and coverage delta staged, then commit, discard and a close with a staged leaf: the counter moves before each next sample',()=>{
  for(const dense of [false,true]){
    const l=withDense(dense,()=>new Probe()),b=new IndexedEventBacking(temp(),()=>{},l);b.bindReplayMetadata();const leaves=b.bindCanonicalLeaves();
    l.registerCounted('eventStaging',()=>b.privateStagingBuffers(),()=>b.stagingVersion.value,'staging');l.sample();
    const {events}=budgetHistory();let previous=null;
    const open=(p)=>{const ev=events[p],h=recordHash(previous,ev,p);b.append(ev);b.registerHash(h);b.registerPosition(ev.id,p);return h;};
    const leaf=n=>Buffer.alloc(32,n);
    let h=open(0);leaves.stage(0,leaf(1));l.sample();b.commit(leaf(1));previous=h;l.sample();
    assert.equal([...b.privateStagingBuffers()].length,0,'commit leaves nothing staged');
    open(1);leaves.stage(1,leaf(2));b.stageCoverageMark(0,3);l.sample();assert.equal([...b.privateStagingBuffers()].length,2,'leaf and delta staged');
    b.discard();l.sample();assert.equal([...b.privateStagingBuffers()].length,0,'discard releases both');
    open(1);leaves.stage(1,leaf(3));b.stageCoverageMark(0,4);l.sample();const before=b.stagingVersion.value;
    b.close();assert.ok(b.stagingVersion.value>before,'close with a staged leaf moves the counter');l.sample();
    assert.equal([...b.privateStagingBuffers()].length,0);assert.deepEqual(l.stale,[],(dense?'dense: ':'')+'stale identity');l.audit();
  }
});

test('A2 scan (R09): an injected SAMPLE_FAULT at the scan scope\'s entry sample, or at its exit sample, is primary; the counted temporary is unregistered (no temporary, its reader never read again)',()=>{
  const {file}=budgetHistory();
  for(const at of ['entry','exit']){
    const SAMPLE_FAULT=Error('SAMPLE_FAULT');
    class Faulty extends Probe{armed=false;fired=0;
      withCountedProvider(p,v,op,line){if(at==='entry')this.armed=true;return super.withCountedProvider(p,v,()=>{const r=op();if(at==='exit')this.armed=true;return r;},line);}
      sample(){if(this.armed){this.armed=false;this.fired++;throw SAMPLE_FAULT;}return super.sample();}}
    const l=new Faulty({stage3A:true}),fd=fs.openSync(file,'r');
    try{assert.throws(()=>replayHeldWithCombinedOwner(fd,{memoryLedger:l,plannedRoots:[0],storeOptions:{tempParent:temp()}}),e=>e===SAMPLE_FAULT&&!Object.hasOwn(e,'cleanupErrors'),at+': SAMPLE_FAULT is primary');}
    finally{fs.closeSync(fd);}
    assert.equal(l.fired,1,at+': the fault fired once');
    const scan=l.find('temporary:counted query');assert.equal(scan.length,1);let reads=0;const read=scan[0].version;scan[0].version=()=>{reads++;return read();};
    const enumerated=scan[0].enumerations;
    assert.equal(l.snapshot().temporaryProvidersActive,0,at+': no temporary provider remains');l.audit();l.sample();
    assert.equal(scan[0].enumerations,enumerated,at+': the removed scan provider is not enumerated again');
  }
});

test('A2 scan growth (R09): a line longer than the carry grows it; the scan\'s counter moves between the replacement and the next sample',()=>{
  const file=path.join(temp(),'long.jsonl');fs.writeFileSync(file,'a'.repeat(200000)+'\n'+'b'.repeat(10)+'\n');
  for(const dense of [false,true]){
    const l=withDense(dense,()=>new Probe({stage3A:true})),fd=fs.openSync(file,'r');let lines=0;
    try{scanHistory(fd,{memoryLedger:l,chunkBytes:4096,lineFormatOf:()=>FORMAT2,parseLine:(_t,_f,_p,position)=>({event:position,recordHash:'h'+position}),onLine:()=>{lines++;l.sample();}});}finally{fs.closeSync(fd);}
    assert.equal(lines,2);const scan=l.find('temporary:counted query');assert.equal(scan.length,1);assert.equal(scan[0].counted,true);
    assert.ok(scan[0].last.ids[2].byteLength>=200000,'the carry grew to hold the long line');
    assert.deepEqual(l.stale,[],(dense?'dense: ':'')+'stale identity');
  }
});

test('A2 anchored route (R10): a failed anchor snapshot and a closed one yield nothing, each with a moved counter, before the next sample',()=>{
  const FAULT=Error('STREAM_FAULT');
  for(const dense of [false,true]){
    const l=withDense(dense,()=>new Probe({stage3A:true}));
    assert.throws(()=>snapshotAnchorChunks((consume)=>{consume(dedicatedBuffer(100));throw FAULT;},'anchors',temp(),{},l),e=>e===FAULT);
    l.sample();const failed=l.find(/^inspectAnchor:/).at(-1);assert.equal(failed.counted,true);assert.deepEqual([...failed.provider()],[],'a failed snapshot yields nothing');
    const ok=snapshotAnchorChunks((consume)=>{consume(dedicatedBuffer(10));return {bytes:10,sha256:'x'};},'anchors',temp(),{},l);l.sample();
    const rec=l.find(/^inspectAnchor:/).at(-1);assert.equal(rec.counted,true);const v=rec.version();ok.close();assert.ok(rec.version()>v,'close moves the counter');l.sample();
    assert.deepEqual([...rec.provider()],[]);assert.deepEqual(l.stale,[],(dense?'dense: ':'')+'stale identity');l.audit();
  }
});

test('A7 evidence tree at every sample: child, reset, replaced top backing, compaction, growth of the new child, close: no stale identity at any sample, dense included',()=>{
  for(const dense of [false,true]){
    const l=withDense(dense,()=>new Probe()),state=createOrdinaryReplayState(FORMAT2);installEntityRuntime(state,{memoryLedger:l,tempParent:temp()});const rt=entityRuntime(state);
    const fill=(e,n)=>{const top=e.list('top');for(let i=0;i<n;i++)top.push(i);};
    let e=rt.createEvidencePositionBacking();let child=e.index('ns');child.set('k',[1,2,3]);fill(e,300);e.reset();fill(e,300);
    e=rt.createEvidencePositionBacking();child=e.index('ns2');child.set('a',[1]);
    const store=e.children[0].store,before=store.workFileMetrics().publishedCompactions;
    for(let i=0;i<120;i++)store.set('c'+i,'v'+i);for(let i=0;i<120;i++)store.delete('c'+i);assert.ok(store.workFileMetrics().publishedCompactions>before,'a compaction swap happened');
    child.clear();for(let i=0;i<200;i++)child.set('g'+i,[i,i+1]);l.sample();l.audit();
    rt.close();l.sample();
    const ev=l.find('evidencePositions');assert.equal(ev.length,1);assert.equal(ev[0].counted,true);
    assert.ok(l.samples>50,'samples '+l.samples);assert.deepEqual(l.stale,[],(dense?'dense: ':'')+'stale identity');
  }
});

// ---- Controls: what the per-sample check sees that final totals do not ----
test('control: a counter moved AFTER the sample (or an ordinary reader certified as counted) leaves final totals right but is a stale identity at the sample; dense mode refuses it with OWNER_LEDGER_AUDIT_MISMATCH',()=>{
  for(const kind of ['moved-after-sample','ordinary-reader-counted']){
    const run=(l)=>{const v=new BackingVersion(),bufs=[dedicatedBuffer(16)];l.registerCounted('p',()=>bufs,kind==='moved-after-sample'?()=>v.value:()=>0,'tables');l.sample();
      bufs[0]=dedicatedBuffer(16);l.sample();v.bump();l.sample();return bufs;};
    const plain=withDense(false,()=>new Probe());const bufs=run(plain);
    // Final totals (a full walk now) agree: the defect is invisible at the end.
    const walk=new OwnerMemoryLedger();walk.register('p',()=>bufs,'tables');const final=plain.sample();assert.equal(final.trackedOwnedBackingBytes,walk.sample().trackedOwnedBackingBytes);assert.equal(final.trackedOwnedBackingCount,1);
    assert.ok(plain.stale.length>=1,kind+': the per-sample check sees the stale identity');
    const dense=withDense(true,()=>new OwnerMemoryLedger());
    assert.throws(()=>run(dense),e=>e instanceof Error&&e.message==='OWNER_LEDGER_AUDIT_MISMATCH',kind+': dense mode');
  }
});
