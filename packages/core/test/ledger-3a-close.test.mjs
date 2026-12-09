// MEM-01 Stage 3A, commit "ledger close outcome" (Builder's coding agent, 18 Nov 2026). 3A note 01, R11 and R12.
// R11 (S3-02; PSEUDOCODE-06 A2 close; TESTS-06 A6): on a stage-3A ledger the first close runs the audit and the final
//   sample under first-error collection (audit error primary, later errors attached in order), marks the ledger FAILED
//   at once on any error, records the outcome; a repeated close does no fallible work and returns or rethrows that
//   outcome; a nested owner that borrowed the ledger drops only its lease.
// R12 (F2): seal eligibility is latched only where the format-2 route is established; the ordinary handoff and a
//   format-2 history refused at k close plainly as INELIGIBLE with no attachment.
// The option is off by default: other ledgers close exactly as before (last rows).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
// 3A commit 6: a stage-3A ledger in the test build refuses stores without a recorded dedicated origin
// (OWNER_LEDGER_SHARED_BACKING), so the stage-3A fixtures use dedicatedBuffer; the option-off row keeps a plain Uint8Array.
import {dedicatedBuffer} from '../src/staging-buffer.ts';
import {openHeldHistoryFacts} from '../src/history-facts-held-owner.ts';
import {recordHash} from '../src/hash.ts';
import {FORMAT1_TEST_TOOLING} from '../src/internal-format1.ts';
import {createLocalDomain,createLocalOwner,openLocalOwner} from '../src/owner.ts';
import {openHistoryStore} from '../src/store.ts';
import {TRELLIS_FORMAT} from '../src/events.ts';
import {loadOwnerKeyFile,ownerKeyPathFor} from '../src/signer.ts';
import {anchorHead,localAnchorLog,anchorsPathFor} from '../src/anchor.ts';
import {tracked} from './support/tmp.mjs';

const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-3a-close-')));
const stage3A=()=>({stage3A:true});
/** Counts the close steps, sees the disposition at the final sample, and injects the named faults. */
class Spy extends OwnerMemoryLedger{
  faults={};calls=[];seenAtSample=[];
  audit(){this.calls.push('audit');if(Object.hasOwn(this.faults,'audit'))throw this.faults.audit;return super.audit();}
  sample(){this.calls.push('sample');this.seenAtSample.push(typeof this.closeOutcome==='function'?this.closeOutcome().disposition:'n/a');if(Object.hasOwn(this.faults,'sample'))throw this.faults.sample;return super.sample();}
}
const spy=(faults={},latched=true)=>{const l=new Spy(stage3A());const buffers=[dedicatedBuffer(16)];l.registerCounted('p',()=>buffers,()=>0,'tables');l.sample();if(latched&&typeof l.latchSealEligibility==='function')l.latchSealEligibility();l.faults=faults;l.calls=[];l.seenAtSample=[];return l;};
const disposition=l=>l.closeOutcome().disposition;

// ---- A6: final sample and primary ----
test('A6 healthy: the first close audits then samples once; a repeated close does no fallible work; ELIGIBLE only at the very end',()=>{
  const l=spy();
  assert.equal(l.close(),undefined);
  assert.deepEqual(l.calls,['audit','sample'],'audit first, then the final sample');
  assert.equal(l.close(),undefined);l.close();
  assert.deepEqual(l.calls,['audit','sample'],'a repeated close runs no audit and no sample');
  assert.deepEqual(l.seenAtSample,['CLOSING'],'no momentary ELIGIBLE before the last sample');
  assert.equal(disposition(l),'ELIGIBLE');assert.deepEqual(l.closeOutcome().errors,[]);
});
test('A6 AUDIT_FIRST alone: exact primary, the final sample still runs and already sees FAILED, repeated close rethrows the same failure',()=>{
  const AUDIT_FIRST=Error('AUDIT_FIRST'),l=spy({audit:AUDIT_FIRST});
  let first;assert.throws(()=>l.close(),e=>{first=e;return e===AUDIT_FIRST;});
  assert.deepEqual(l.calls,['audit','sample'],'the final sample is attempted after the audit failure');
  assert.equal(Object.hasOwn(first,'cleanupErrors'),false,'a single fault carries no attachment');
  assert.throws(()=>l.close(),e=>e===first,'the repeated close reports the same terminal failure');
  assert.deepEqual(l.calls,['audit','sample'],'and does no fallible work');
  assert.deepEqual(l.seenAtSample,['FAILED'],'marked FAILED at once, before the last sample');
  assert.equal(disposition(l),'FAILED');assert.deepEqual(l.closeOutcome().errors,[AUDIT_FIRST]);
});
test('A6 SAMPLE_LAST alone: exact primary, FAILED, repeated close rethrows the same failure without sampling again',()=>{
  const SAMPLE_LAST=Error('SAMPLE_LAST'),l=spy({sample:SAMPLE_LAST});
  assert.throws(()=>l.close(),e=>e===SAMPLE_LAST&&!Object.hasOwn(e,'cleanupErrors'));
  assert.throws(()=>l.close(),e=>e===SAMPLE_LAST);
  assert.deepEqual(l.calls,['audit','sample']);
  assert.equal(disposition(l),'FAILED');
});
test('A6 AUDIT_FIRST and SAMPLE_LAST: AUDIT_FIRST primary with SAMPLE_LAST as the first attached cleanup error',()=>{
  const AUDIT_FIRST=Error('AUDIT_FIRST'),SAMPLE_LAST=Error('SAMPLE_LAST'),l=spy({audit:AUDIT_FIRST,sample:SAMPLE_LAST});
  assert.throws(()=>l.close(),e=>e===AUDIT_FIRST&&Array.isArray(e.cleanupErrors)&&e.cleanupErrors.length===1&&e.cleanupErrors[0]===SAMPLE_LAST);
  assert.throws(()=>l.close(),e=>e===AUDIT_FIRST&&e.cleanupErrors.length===1,'the same failure, attached once');
  assert.deepEqual(l.calls,['audit','sample']);
  assert.equal(disposition(l),'FAILED');assert.deepEqual(l.closeOutcome().errors,[AUDIT_FIRST,SAMPLE_LAST]);
});
test('A6 a thrown undefined keeps its presence: close rethrows undefined, repeated close too, FAILED',()=>{
  const l=spy({audit:undefined});
  let caught=0;for(let i=0;i<2;i++)try{l.close();}catch(e){assert.equal(e,undefined);caught++;}
  assert.equal(caught,2);assert.deepEqual(l.calls,['audit','sample']);assert.equal(disposition(l),'FAILED');
});
test('A6 a real audit mismatch at close is primary (OWNER_LEDGER_AUDIT_MISMATCH); the final sample still runs; FAILED',()=>{
  const l=new Spy(stage3A()),buffers=[dedicatedBuffer(8)];l.registerCounted('liar',()=>buffers,()=>0,'tables');l.sample();l.latchSealEligibility?.();
  buffers.push(dedicatedBuffer(8));l.calls=[];
  assert.throws(()=>l.close(),e=>e instanceof Error&&e.message==='OWNER_LEDGER_AUDIT_MISMATCH');
  assert.deepEqual(l.calls,['audit','sample']);
  assert.throws(()=>l.close(),e=>e.message==='OWNER_LEDGER_AUDIT_MISMATCH');assert.deepEqual(l.calls,['audit','sample']);
  assert.equal(disposition(l),'FAILED');
});
test('A6 an owner failure after the latch (refuse or poison) closes as FAILED, never ELIGIBLE; an unlatched ledger closes INELIGIBLE',()=>{
  const refused=spy();refused.refuse();refused.close();assert.equal(disposition(refused),'FAILED');
  const poisoned=spy();poisoned.poison();poisoned.close();assert.equal(disposition(poisoned),'FAILED');
  const plain=spy({},false);plain.close();assert.equal(disposition(plain),'INELIGIBLE');
  const late=spy({},false);late.refuse();late.latchSealEligibility();late.close();assert.equal(disposition(late),'INELIGIBLE','a failed ledger cannot be latched');
  const closed=spy({},false);closed.close();closed.latchSealEligibility();assert.equal(disposition(closed),'INELIGIBLE','a closed ledger cannot be latched');
});

// ---- R12 and the shared ledger: real held histories with an anchor log ----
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
/** Invalid at k: one undeclared data field at position k, every later hash recomputed so the chain itself is sound. */
function invalidAt(historyFile,k){
  const rows=fs.readFileSync(historyFile,'utf8').trim().split('\n').map(l=>JSON.parse(l));
  rows[k].event={...rows[k].event,data:{...rows[k].event.data,bogus:1}};let previous=rows[k-1].recordHash;
  for(let p=k;p<rows.length;p++){rows[p].previousHash=previous;rows[p].recordHash=recordHash(previous,rows[p].event,p);previous=rows[p].recordHash;}
  fs.writeFileSync(historyFile,rows.map(r=>JSON.stringify(r)).join('\n')+'\n');
}
/** The held descriptors stay open for the facts' lifetime (they are borrowed); they close after the facts. */
function openFacts(historyFile,ledger,witness=false,acquisition={}){
  const fd=fs.openSync(historyFile,'r'),afd=fs.openSync(historyFile+'.anchors','r'),descriptors=()=>{fs.closeSync(fd);fs.closeSync(afd);};
  let o;try{o=openHeldHistoryFacts({history:{fd,size:fs.fstatSync(fd).size},companions:{anchors:{fd:afd,size:fs.fstatSync(afd).size,label:historyFile+'.anchors'},pin:{bytes:fs.readFileSync(historyFile+'.head'),label:historyFile+'.head'}},witness},{workParent:temp(),...(ledger===undefined?{}:{memoryLedger:ledger})},acquisition);}
  catch(error){descriptors();throw error;}
  return {kind:o.kind,identity:()=>o.identity(),capacity:()=>o.capacity(),dutySummary:()=>o.dutySummary(),close(){try{o.close();}finally{descriptors();}}};
}
const facts=o=>JSON.parse(JSON.stringify({kind:o.kind,identity:o.identity(),capacity:o.capacity(),duties:o.dutySummary()}));

test('R12 ordinary history with anchors: same facts as a plain ledger; the nested replay owner leaves the borrowed ledger open; its outer close records INELIGIBLE',async()=>{
  const h=await heldHistory(true);
  const plain=openFacts(h),expected=facts(plain);plain.close();
  const l=new Spy(stage3A()),o=openFacts(h,l);
  assert.deepEqual(facts(o),expected,'ordinary results unchanged');assert.equal(expected.kind,'ORDINARY');
  o.close();
  assert.equal(disposition(l),'OPEN','the nested owners dropped only their lease');
  l.calls=[];l.close();assert.deepEqual(l.calls,['audit','sample'],'the outer owner runs the end check');
  assert.equal(disposition(l),'INELIGIBLE');assert.deepEqual(l.closeOutcome().errors,[]);
  l.close();assert.deepEqual(l.calls,['audit','sample']);
});
test('R12 format-2 history with anchors: eligibility latched at the format-2 route; the shared ledger closes once, at its outer owner, as ELIGIBLE',async()=>{
  const h=await heldHistory(false);
  const plain=openFacts(h),expected=facts(plain);plain.close();
  const l=new Spy(stage3A()),o=openFacts(h,l);
  assert.deepEqual(facts(o),expected,'format-2 results unchanged');assert.equal(expected.kind,'FORMAT2');
  o.close();assert.equal(disposition(l),'OPEN','the facts owner dropped only its lease');
  l.calls=[];l.close();l.close();assert.deepEqual(l.calls,['audit','sample'],'finalized once');
  assert.equal(disposition(l),'ELIGIBLE');
});
test('R12 format-2 open that fails after the route is established poisons the ledger: FAILED, never ELIGIBLE',async()=>{
  const h=await heldHistory(false),l=new Spy(stage3A());
  const POLICY_FAULT=Error('POLICY_FAULT');
  assert.throws(()=>openFacts(h,l,'OFFLINE',{openMinimumPolicy(){throw POLICY_FAULT;}}),e=>e===POLICY_FAULT,'the minimum policy opens after the format-2 route is established');
  l.close();assert.equal(disposition(l),'FAILED');
});
test('R12 format-2 history refused at k, with anchors: exact INVALID_HISTORY at k with no attachment; the ledger closes plainly as INELIGIBLE',async()=>{
  const h=await heldHistory(false),k=3;invalidAt(h,k);
  const l=new Spy(stage3A());
  assert.throws(()=>openFacts(h,l),e=>e.code==='INVALID_HISTORY'&&e.detail?.position===k&&e.detail?.code==='EVENT_DATA_INVALID'&&e.message==='history rejected at position 3: EVENT_DATA_INVALID ($.data.bogus: is not a declared field)'&&!Object.hasOwn(e,'cleanupErrors'));
  l.close();assert.equal(disposition(l),'INELIGIBLE');assert.deepEqual(l.closeOutcome().errors,[]);
  const owned=()=>openFacts(h);
  assert.throws(owned,e=>e.code==='INVALID_HISTORY'&&e.detail?.position===k&&!Object.hasOwn(e,'cleanupErrors'),'the same refusal when the facts owner owns its ledger');
});

// ---- Option off: today's close (sessions and every other ledger) ----
test('option off: close is unchanged (a repeated close audits and samples again; an audit fault skips the sample); UNRECORDED',()=>{
  const l=new Spy(),buffers=[new Uint8Array(16)];l.registerCounted('p',()=>buffers,()=>0,'tables');l.sample();l.latchSealEligibility();l.calls=[];
  l.close();l.close();assert.deepEqual(l.calls,['audit','sample','audit','sample']);
  const f=new Spy(),AUDIT_FIRST=Error('AUDIT_FIRST');f.faults={audit:AUDIT_FIRST,sample:Error('SAMPLE_LAST')};
  assert.throws(()=>f.close(),e=>e===AUDIT_FIRST&&!Object.hasOwn(e,'cleanupErrors'));assert.deepEqual(f.calls,['audit']);
  assert.equal(disposition(l),'UNRECORDED');assert.equal(disposition(f),'UNRECORDED');
});
