// MEM-01 3B commit 4b: the independent claims cross-check at the seal points. Builder (Claude), 20 Nov 2026.
// PSEUDOCODE-06 B1 ("compare fresh active set and independently owned claims ... reject unknown, missing") and TESTS-06 B2
// ("Omit/invent one claim"). At OPEN and CLOSE the facts owner gathers the work files its components hold (each owner's
// workFiles(), not the ledger's registry) and the ledger compares them with its active set before the sweep: a claimed file
// that is not registered on this ledger, already closed or claimed twice (missing), or an active Core file nobody claims
// (unknown), refuses WF and poisons the ledger; gateway query metadata is exempt when unclaimed. WF = RecordStoreError
// READ_UNAVAILABLE / WORK_FILE_MISMATCH. The omission and invention are injected by overriding one owner's workFiles() on
// its prototype for the length of one row (no seam key).
// Rows:
//  CONTROL      a real format-2 held history with an anchor log on a stage-3A ledger: OPEN and CLOSE each compare the claims
//               (every active file claimed once, the runtime's components and both anchor stores) and the ledger seals.
//  OMIT OPEN    the runtime leaves its first file out: OPEN refuses WF before its sweep; FAILED, NOT_SEALED.
//  OMIT CLOSE   after a passed OPEN, the event backing leaves out its one file: the facts close refuses WF before the CLOSE
//               sweep; FAILED, NOT_SEALED.
//  INVENT OPEN  the runtime also claims a file that no ledger registered: WF at OPEN.
//  INVENT CLOSE the runtime also claims a file of this ledger that is already closed: WF at CLOSE.
//  DIRECT       on a bare latched ledger: a file claimed twice, a file of another ledger, an unclaimed Core file: WF; an
//               unclaimed gateway query metadata file is exempt.
//  D7           option-off and ledger-less owners, and the ordinary route on a stage-3A ledger, never gather claims.
// Red on the parent (40ed62ab): the seal points take no claims, so CONTROL finds no comparison and every omitted or
// invented claim goes unnoticed: the owner closes ELIGIBLE and SEALED.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {WorkFile} from '../src/s1/work-file.ts';
import {EntityRuntime} from '../src/entity-runtime.ts';
import {HeldEventBacking} from '../src/held-event-backing.ts';
import {InspectMetadataWork} from '../src/inspect-metadata-work.ts';
import {openHeldHistoryFacts} from '../src/history-facts-held-owner.ts';
import {FORMAT1_TEST_TOOLING} from '../src/internal-format1.ts';
import {createLocalDomain,createLocalOwner,openLocalOwner} from '../src/owner.ts';
import {openHistoryStore} from '../src/store.ts';
import {TRELLIS_FORMAT} from '../src/events.ts';
import {loadOwnerKeyFile,ownerKeyPathFor} from '../src/signer.ts';
import {anchorHead,localAnchorLog,anchorsPathFor} from '../src/anchor.ts';
import {tracked} from './support/tmp.mjs';

const temp=()=>{const d=fs.realpathSync(tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'seal-3b-claims-'))));fs.chmodSync(d,0o700);return d;};
const code=e=>e===undefined?undefined:[e.name,e.code,{...e.detail}];
const WF=['RecordStoreError','READ_UNAVAILABLE',{reason:'WORK_FILE_MISMATCH'}];
const thrown=fn=>{try{fn();}catch(e){return e;}return undefined;};
const stage3A=()=>new OwnerMemoryLedger({stage3A:true});
const outcome=l=>({disposition:l.closeOutcome().disposition,...l.sealOutcome()});
const SEALED={disposition:'ELIGIBLE',eligible:true,seal:'SEALED'},REFUSED={disposition:'FAILED',eligible:true,seal:'NOT_SEALED'};

let tick=1000;const now=()=>++tick;
async function heldHistory(ordinary){
  const historyFile=path.join(temp(),'history.jsonl');
  const config={historyFile,owner:'owner',controller:'controller',now,witness:false,...(ordinary?{format:TRELLIS_FORMAT,[FORMAT1_TEST_TOOLING]:true,domain:{protocol:'irontrellis',version:'1',deploymentId:'own-case'}}:{domain:createLocalDomain()})};
  const owner=await createLocalOwner(config);for(let i=0;i<5;i++)await owner.createAgent({id:'agent:'+i});await owner.flush();owner.close();
  const key=loadOwnerKeyFile(ownerKeyPathFor(historyFile)),store=openHistoryStore(historyFile,{signer:key,...(ordinary?{readOnlyFormats:false,[FORMAT1_TEST_TOOLING]:true}:{})});
  await anchorHead(store,key,localAnchorLog(anchorsPathFor(historyFile)),{id:'event:anchor:1',anchoredAt:now()});store.close();
  const again=openLocalOwner(config);await again.createAgent({id:'agent:after-anchor'});await again.flush();again.close();
  return historyFile;
}
function openFacts(historyFile,ledger){
  const fd=fs.openSync(historyFile,'r'),afd=fs.openSync(historyFile+'.anchors','r'),descriptors=()=>{fs.closeSync(fd);fs.closeSync(afd);};
  let o;try{o=openHeldHistoryFacts({history:{fd,size:fs.fstatSync(fd).size},companions:{anchors:{fd:afd,size:fs.fstatSync(afd).size,label:historyFile+'.anchors'},pin:{bytes:fs.readFileSync(historyFile+'.head'),label:historyFile+'.head'}},witness:false},{workParent:temp(),...(ledger===undefined?{}:{memoryLedger:ledger})});}
  catch(error){descriptors();throw error;}
  return {o,close(){try{o.close();}finally{descriptors();}}};
}
/** Overrides one owner's workFiles() for the length of run (test-only, on its prototype): the original's files pass through
 * change(files), and every call is counted. On the parent the method does not exist and nothing calls it. */
function override(Owner,change,run){
  const original=Owner.prototype.workFiles,seen={calls:0};
  Owner.prototype.workFiles=function*(){seen.calls++;yield* change(original===undefined?[]:[...original.call(this)]);};
  try{return run(seen);}finally{if(original===undefined)delete Owner.prototype.workFiles;else Owner.prototype.workFiles=original;}
}
const same=files=>files;
const census=l=>{const c=l.sealCensus();return {OPEN:c.phases?.OPEN,CLOSE:c.phases?.CLOSE,claimChecks:c.claimChecks,claimedFiles:c.claimedFiles,active:c.active,swept:c.sweptFiles};};
let history;const held=async()=>history??=await heldHistory(false);

test('CONTROL: OPEN and CLOSE compare the claims with the active set (every active file claimed once) and the ledger seals',async()=>{
  const h=await held(),l=stage3A();
  override(EntityRuntime,same,runtime=>override(InspectMetadataWork,same,anchors=>{
    const f=openFacts(h,l),open=census(l);
    assert.deepEqual({checks:open.claimChecks,claimed:open.claimedFiles,OPEN:open.OPEN},{checks:1,claimed:open.active,OPEN:1},'OPEN compared every active file with a claim: '+JSON.stringify(open));
    assert.ok(open.active>=10,'the owner holds its work files: '+JSON.stringify(open));
    assert.deepEqual({runtime:runtime.calls,anchors:anchors.calls},{runtime:1,anchors:2},'the runtime and both anchor stores were asked once');
    f.close();
    assert.deepEqual({checks:census(l).claimChecks,CLOSE:census(l).CLOSE,runtime:runtime.calls,anchors:anchors.calls},{checks:2,CLOSE:1,runtime:2,anchors:4});
  }));
  l.close();
  assert.deepEqual(outcome(l),SEALED);
});

/** One row's result: the error the seal point raised (if any), the seal counts it left, and the ledger's outcome once every
 * owner closed. A row that raises nothing closes the facts as usual, so the parent shows what the command would publish. */
function row(l,f,e,counts){if(e===undefined)try{f?.close();}catch(error){e=error;}l.close();return {error:code(e),...counts,...outcome(l)};}

test('OMIT OPEN: the runtime leaves out one file it holds: OPEN refuses WF before its sweep; FAILED, NOT_SEALED',async()=>{
  const h=await held(),l=stage3A();let f;
  const e=override(EntityRuntime,files=>files.slice(1),()=>thrown(()=>{f=openFacts(h,l);}));
  const counts={OPEN:census(l).OPEN,checks:census(l).claimChecks};
  assert.deepEqual(row(l,f,e,counts),{error:WF,OPEN:0,checks:0,...REFUSED},'an unknown file refuses OPEN, before its sweep');
});

test('OMIT CLOSE: after a passed OPEN one owner (the event backing) leaves out its file: CLOSE refuses WF before its sweep',async()=>{
  const h=await held(),l=stage3A(),f=openFacts(h,l);
  assert.equal(census(l).OPEN,1);
  const swept=census(l).swept;let asked=0;
  // MEM-01 3C (C2): on this route (the facts bridge on a stage-3A ledger) the event backing is the held one; its one file is
  // the unopened, empty spool it registers.
  const e=override(HeldEventBacking,()=>[],seen=>{const e=thrown(()=>f.close());asked=seen.calls;return e;});
  const counts={CLOSE:census(l).CLOSE,sweptSinceOpen:census(l).swept-swept};
  assert.deepEqual(row(l,undefined,e,counts),{error:WF,CLOSE:0,sweptSinceOpen:0,...REFUSED},'an unknown file refuses CLOSE; no CLOSE sweep ran and the closers that followed swept nothing');
  assert.equal(asked,1,'the event backing was asked once, at CLOSE');
});

test('INVENT OPEN: the runtime also claims a file no ledger registered: WF at OPEN; FAILED, NOT_SEALED',async()=>{
  const h=await held(),l=stage3A(),stray=new WorkFile({tempParent:temp()});let f;
  const e=override(EntityRuntime,files=>[...files,stray],()=>thrown(()=>{f=openFacts(h,l);}));
  const counts={OPEN:census(l).OPEN};stray.close();
  assert.deepEqual(row(l,f,e,counts),{error:WF,OPEN:0,...REFUSED},'a missing file refuses OPEN');
});

test('INVENT CLOSE: the runtime also claims a file of this ledger that is already closed: WF at CLOSE; FAILED, NOT_SEALED',async()=>{
  const h=await held(),l=stage3A(),f=openFacts(h,l),gone=new WorkFile({tempParent:temp(),memoryLedger:l});gone.close();
  const e=override(EntityRuntime,files=>[...files,gone],()=>thrown(()=>f.close()));
  assert.deepEqual(row(l,undefined,e,{CLOSE:census(l).CLOSE}),{error:WF,CLOSE:0,...REFUSED},'a closed file claimed refuses CLOSE');
});

test('DIRECT: claimed twice, another ledger\'s file, an unclaimed Core file: WF; an unclaimed gateway query metadata file is exempt',()=>{
  const made=l=>{const f=new WorkFile({tempParent:temp(),memoryLedger:l});f.append(Buffer.alloc(100,1));return f;};
  const case_=claims=>{const l=stage3A();l.latchSealEligibility();const a=made(l),b=made(l),other=stage3A(),c=made(other);
    const e=thrown(()=>l.sealPoint('OPEN',()=>claims({a,b,c})));const result={error:code(e),OPEN:census(l).OPEN};
    for(const f of [a,b,c])f.close();l.close();other.close();return {...result,disposition:l.closeOutcome().disposition};};
  assert.deepEqual(case_(({a,b})=>[a,b]),{error:undefined,OPEN:1,disposition:'ELIGIBLE'},'the control passes');
  assert.deepEqual(case_(({a,b})=>[a,b,a]),{error:WF,OPEN:0,disposition:'FAILED'},'claimed twice');
  assert.deepEqual(case_(({a,b,c})=>[a,b,c]),{error:WF,OPEN:0,disposition:'FAILED'},'a file of another ledger');
  assert.deepEqual(case_(({a})=>[a]),{error:WF,OPEN:0,disposition:'FAILED'},'an unclaimed Core file');
  assert.deepEqual(case_(({a,b})=>[a,b,{}]),{error:WF,OPEN:0,disposition:'FAILED'},'something that is not a work file');
  const l=stage3A();l.latchSealEligibility();const a=made(l),query=new InspectMetadataWork(temp(),{},l);query.table('rows').set(1,'x');
  assert.equal(thrown(()=>l.sealPoint('CLOSE',()=>[a])),undefined,'unclaimed gateway query metadata is exempt');
  assert.equal(census(l).CLOSE,1);
  a.close();query.close();l.close();assert.deepEqual(outcome(l),SEALED);
});

// MR-145 (f20, the D7 reversal for library owners): a ledger-less facts owner builds a stage-3A ledger, so it is no longer in
// the never-gathers set: it gathers claims at OPEN and CLOSE like an owner on a caller's stage-3A ledger (until f20 this
// row asserted zero calls for it too). The option-off owner and the ordinary route still never gather.
test('D7: option-off owners and the ordinary route never gather claims; MR-145: a ledger-less owner gathers them at OPEN and CLOSE',async()=>{
  const h=await held(),ordinary=await heldHistory(true);
  override(EntityRuntime,same,runtime=>override(InspectMetadataWork,same,anchors=>{
    {const ledger=new OwnerMemoryLedger();const f=openFacts(h,ledger);f.close();ledger.close();}
    const l=stage3A(),f=openFacts(ordinary,l);assert.equal(f.o.kind,'ORDINARY');f.close();l.close();
    assert.deepEqual({declined:l.sealCensus().declined,checks:l.sealCensus().claimChecks??0},{declined:true,checks:0});
    assert.deepEqual({runtime:runtime.calls,anchors:anchors.calls},{runtime:0,anchors:0});
    {const g=openFacts(h,undefined);g.close();}
    assert.deepEqual({runtime:runtime.calls,anchors:anchors.calls},{runtime:2,anchors:4},'MR-145: the ledger-less owner gathered claims at its two seal points');
  }));
});
