// MEM-01 Stage 3A, commit "evidence successor custody" (Builder's coding agent, 18 Nov 2026). 3A note 01, R03.
// R03 (PSEUDOCODE-06 A2 bullet 1; TESTS-06 A7; Sec IMP-1): a reset successor (EvidencePositionBacking.reset) and a
//   replacement backing (EntityRuntime.createEvidencePositionBacking) are built while the old one stays owned, then
//   swapped and published, and only then is the old one closed. A failed build leaves the old one in place, owned once;
//   a failed close keeps its error primary; either failure stops the owner (F). A partly built store closes what it
//   acquired. The counter stays shared with every successor (R01).
// Healthy row: child, reset, replaced top backing, compaction, growth of the new child, close: the trusted counter
//   and a walk of the whole tree agree at every step (and the dense audit, when IRONTRELLIS_TEST_LEDGER_DENSE_AUDIT=1).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {EvidencePositionBacking} from '../src/evidence-position-backing.ts';
import {SourceIntentIndex} from '../src/source-intent-index.ts';
import {createOrdinaryReplayState} from '../src/state.ts';
import {FORMAT2} from '../src/s1/foundation.ts';
import {installEntityRuntime,entityRuntime} from '../src/entity-runtime.ts';
import {tracked} from './support/tmp.mjs';

const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-3a-evidence-')));
const IO=label=>Object.assign(new Error('EIO: injected '+label),{code:'EIO'});
/** Fails the n-th later work-file registration (a store's allocation duty) with the given error. */
class FaultLedger extends OwnerMemoryLedger{
  #armed=0;#fault;
  arm(n,fault){this.#armed=n;this.#fault=fault;}
  registerWorkFile(...a){if(this.#armed>0&&--this.#armed===0)throw this.#fault;return super.registerWorkFile(...a);}
}
class WalkEveryTime extends OwnerMemoryLedger{registerVersioned(name,provider,_version,line){this.register(name,provider,line);}}
// Every close attempt of every store, per instance; a planned fault is thrown after the real close ran.
const attempts=new Map(),closeFaults=new Map(),originalClose=SourceIntentIndex.prototype.close;
SourceIntentIndex.prototype.close=function(){attempts.set(this,(attempts.get(this)??0)+1);originalClose.call(this);const f=closeFaults.get(this);if(f!==undefined){closeFaults.delete(this);throw f;}};
test.after(()=>{SourceIntentIndex.prototype.close=originalClose;});
const tried=store=>attempts.get(store)??0;
const liveFiles=l=>l.workFileInputs().activeFileInstances;
// 3A fix M7 residual (Coordinator ruling by observation against aa004ae; D40 change): the R03 custody rows (reset builds the
// successor first; a failed child build stops the owner) now run on a stage-3A ledger, the only ledger with that behavior;
// option-off reset and index() are pinned to their aa004ae behavior in ledger-3a-fix-m7r.test.mjs.
function backing(stage3A=false){const l=new FaultLedger(stage3A?{stage3A:true}:{}),failed={n:0};const e=new EvidencePositionBacking(temp(),l,()=>{},()=>{failed.n++;});return {l,e,failed};}
const fill=(e,n)=>{const top=e.list('top');for(let i=0;i<n;i++)top.push(i);};

test('A7 healthy: child, reset, replaced top backing, compaction, growth of the new child, close: counter and full walk agree at every step',()=>{
  const l=new OwnerMemoryLedger(),state=createOrdinaryReplayState(FORMAT2);installEntityRuntime(state,{memoryLedger:l,tempParent:temp()});const rt=entityRuntime(state);
  const provider=()=>rt.evidencePositions?.privateMemoryBuffers()??[],version=()=>rt.evidenceBackingVersion.value;
  const trusted=new OwnerMemoryLedger(),walked=new WalkEveryTime();trusted.registerCounted('e',provider,version,'tables');walked.registerVersioned('e',provider,version,'tables');
  const setOf=()=>new Set([...provider()].map(v=>v.buffer));let lastV=version(),lastSet=setOf(),moves=0;
  const check=label=>{trusted.sample();walked.sample();l.sample();l.audit();assert.deepEqual(trusted.classifiedBacking(),walked.classifiedBacking(),label);
    const v=version(),s=setOf();if(s.size!==lastSet.size||[...s].some(b=>!lastSet.has(b))){assert.notEqual(v,lastV,label+': the buffer set moved without the counter');moves++;}lastV=v;lastSet=s;};
  let e=rt.createEvidencePositionBacking();check('created');
  let child=e.index('ns');child.set('k',[1,2,3]);check('child');
  fill(e,300);check('top grows');
  e.reset();check('reset');fill(e,300);check('reset successor grows');
  const oldTop=e;e=rt.createEvidencePositionBacking();assert.notEqual(e,oldTop);check('top backing replaced');
  child=e.index('ns2');child.set('a',[1]);check('new child');
  const store=e.children[0].store,before=store.workFileMetrics().publishedCompactions;
  for(let i=0;i<120;i++)store.set('c'+i,'v'+i);check('fill');for(let i=0;i<120;i++)store.delete('c'+i);check('drain');
  assert.ok(store.workFileMetrics().publishedCompactions>before,'a compaction swap happened');
  child.clear();check('child reset');for(let i=0;i<200;i++)child.set('g'+i,[i,i+1]);check('the new child grows again');
  rt.close();check('closed');assert.ok(moves>=8,'moves '+moves);
});

test('A7 reset, successor allocation fails part-way: IO primary, F, the old store stays in place and is closed exactly once, nothing leaks',()=>{
  const {l,e,failed}=backing(true);fill(e,50);const old=e.store,fault=IO('successor');
  l.arm(2,fault); // the successor's second work file: its first one is already acquired
  assert.throws(()=>e.reset(),x=>x===fault&&!Object.hasOwn(x,'cleanupErrors'));
  assert.equal(failed.n,1,'the owner is marked failed');
  assert.equal(tried(old),0,'the old store was not closed before its successor existed');assert.equal(e.store,old);
  e.close();assert.equal(tried(old),1,'closed exactly once');assert.equal(liveFiles(l),0,'no work file left registered');
});
test('A7 reset, successor allocation fails at once: IO primary, F, old store closed exactly once',()=>{
  const {l,e,failed}=backing(true);fill(e,10);const old=e.store,fault=IO('successor');l.arm(1,fault);
  assert.throws(()=>e.reset(),x=>x===fault);assert.equal(failed.n,1);assert.equal(e.store,old);assert.equal(tried(old),0);
  e.close();assert.equal(tried(old),1);assert.equal(liveFiles(l),0);
});
test('A7 reset, the old store fails to close: IO primary, F, the successor is installed, each store closed exactly once',()=>{
  const {l,e,failed}=backing(true);fill(e,50);const old=e.store,fault=IO('old close');closeFaults.set(old,fault);
  assert.throws(()=>e.reset(),x=>x===fault);
  assert.equal(failed.n,1);assert.notEqual(e.store,old,'the successor was published before the old store closed');assert.equal(tried(old),1);
  const successor=e.store;e.close();assert.equal(tried(old),1,'not closed again');assert.equal(tried(successor),1);assert.equal(liveFiles(l),0);
});
test('A7 child allocation fails part-way: IO primary, F, no child added, nothing leaks',()=>{
  const {l,e,failed}=backing(true);const fault=IO('child');l.arm(2,fault);
  assert.throws(()=>e.index('ns'),x=>x===fault&&!Object.hasOwn(x,'cleanupErrors'));
  assert.equal(failed.n,1);assert.equal(e.children.length,0);
  e.close();assert.equal(liveFiles(l),0,'the partly built child store closed what it had acquired');
});
// 3A fix M7 (blind review 3A-01, finding 7; ruling D7; D40 change): this row pinned the stage-3A error shape on an option-off
// ledger. A default (option-off) ledger keeps the pre-3A shape: AggregateError('EVIDENCE_POSITION_CLOSE') at every level,
// each child's own aggregate inside its parent's. The stage-3A shape (first error primary, later attached) is its twin.
test('A7 child cleanup errors at close, option off (D7): the pre-3A nesting: an EVIDENCE_POSITION_CLOSE aggregate of the children\'s aggregates; every store closed once',()=>{
  const {l,e}=backing();const a=e.index('a'),b=e.index('b'),c=e.index('c');a.set('k',[1]);b.set('k',[2]);c.set('k',[3]);
  const stores=[e.store,...e.children.map(x=>x.store)],first=IO('child a close'),second=IO('child c close');
  closeFaults.set(e.children[0].store,first);closeFaults.set(e.children[2].store,second);
  assert.throws(()=>e.close(),x=>x instanceof AggregateError&&x.message==='EVIDENCE_POSITION_CLOSE'&&x.errors.length===2
    &&x.errors[0] instanceof AggregateError&&x.errors[0].message==='EVIDENCE_POSITION_CLOSE'&&x.errors[0].errors.length===1&&x.errors[0].errors[0]===first
    &&x.errors[1] instanceof AggregateError&&x.errors[1].message==='EVIDENCE_POSITION_CLOSE'&&x.errors[1].errors.length===1&&x.errors[1].errors[0]===second
    &&!Object.hasOwn(first,'cleanupErrors'));
  for(const s of stores)assert.equal(tried(s),1);assert.equal(liveFiles(l),0);
  e.close();for(const s of stores)assert.equal(tried(s),1,'a repeated close does nothing');
});
test('A7 child cleanup errors at close, stage-3A ledger: the first injected error is primary, the next attached in order; every store closed once',()=>{
  const l=new FaultLedger({stage3A:true}),e=new EvidencePositionBacking(temp(),l,()=>{},()=>{});const a=e.index('a'),b=e.index('b'),c=e.index('c');a.set('k',[1]);b.set('k',[2]);c.set('k',[3]);
  const stores=[e.store,...e.children.map(x=>x.store)],first=IO('child a close'),second=IO('child c close');
  closeFaults.set(e.children[0].store,first);closeFaults.set(e.children[2].store,second);
  assert.throws(()=>e.close(),x=>x===first&&Array.isArray(x.cleanupErrors)&&x.cleanupErrors.length===1&&x.cleanupErrors[0]===second);
  for(const s of stores)assert.equal(tried(s),1);assert.equal(liveFiles(l),0);
  e.close();for(const s of stores)assert.equal(tried(s),1,'a repeated close does nothing');
});
// Review 3A-02 finding 6 (D40 change): the two replaced-top-backing rows below pin the R03 custody, which only a stage-3A ledger
// has now (option-off replacement is back to aa004ae, pinned in ledger-3a-delta-evidence-order.test.mjs); they run stage-3A.
function runtime(){const l=new FaultLedger({stage3A:true}),state=createOrdinaryReplayState(FORMAT2);installEntityRuntime(state,{memoryLedger:l,tempParent:temp()});return {l,rt:entityRuntime(state)};}
test('A7 replaced top backing, the new one fails to allocate: IO primary, the runtime stops, the old backing stays installed and open',()=>{
  const {l,rt}=runtime(),old=rt.createEvidencePositionBacking();fill(old,20);const oldStore=old.store,fault=IO('replacement');l.arm(1,fault);
  assert.throws(()=>rt.createEvidencePositionBacking(),x=>x===fault);
  assert.equal(rt.stopped,true);assert.equal(rt.evidencePositions,old);assert.equal(tried(oldStore),0);
  rt.close();assert.equal(tried(oldStore),1);
});
test('A7 replaced top backing, the old one fails to close: IO primary, the runtime stops, the new backing is installed; each closed once',()=>{
  const {rt}=runtime(),old=rt.createEvidencePositionBacking();fill(old,20);const oldStore=old.store,fault=IO('old backing close');closeFaults.set(oldStore,fault);
  assert.throws(()=>rt.createEvidencePositionBacking(),x=>x===fault);
  assert.equal(rt.stopped,true);assert.notEqual(rt.evidencePositions,old);const fresh=rt.evidencePositions.store;
  rt.close();assert.equal(tried(oldStore),1);assert.equal(tried(fresh),1);
});
