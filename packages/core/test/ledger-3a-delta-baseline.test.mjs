// MEM-01 Stage 3A, blind delta review 3A-02 finding 5 (Medium; Coordinator RULINGS-10), Builder's coding agent. In the test
// build, a failed capture pass cleared the recorded version of every provider it had enumerated (3A item 4). That erased
// the baseline: after an unrelated provider failed once, a provider that then changed its backing (or its order) under
// the same version was re-recorded without complaint, and the ledger closed ELIGIBLE. Now the last validated record stays
// the baseline and such providers are enumerated and compared again until a pass completes. Controls: a real version
// bump, and the restoration of a revoked grant, pass.
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {dedicatedBuffer} from '../src/staging-buffer.ts';
import {BackingVersion} from '../src/backing-version.ts';

const mismatch=e=>e instanceof Error&&e.message==='OWNER_LEDGER_AUDIT_MISMATCH';
/** P: a counted provider whose shown stores the test sets; Q: a counted provider that throws once when armed. */
function setup(){const l=new OwnerMemoryLedger({stage3A:true}),a=dedicatedBuffer(8),b=dedicatedBuffer(16),c=dedicatedBuffer(24),vp=new BackingVersion(),vq=new BackingVersion(),Q={armed:false,fault:new Error('Q_ONCE')};
  const P={shown:[a,b]};l.registerCounted('P',()=>P.shown,()=>vp.value,'tables');
  l.registerCounted('Q',()=>{if(Q.armed){Q.armed=false;throw Q.fault;}return [];},()=>vq.value,'tables');
  l.latchSealEligibility();l.sample();l.audit();return {l,a,b,c,vp,vq,P,Q};}
test('delta finding 5: after an unrelated provider fails once, a backing change under the same version is still refused, on every retry; FAILED',()=>{
  const {l,c,P,Q}=setup();Q.armed=true;assert.throws(()=>l.audit(),e=>e===Q.fault);
  P.shown=[c];
  for(let i=0;i<3;i++)assert.throws(()=>l.audit(),mismatch,'retry '+i);
  assert.throws(()=>l.close(),mismatch);assert.equal(l.closeOutcome().disposition,'FAILED');
});
test('delta finding 5: a pure reorder under the same version is refused on every later audit, not only the first',()=>{
  const {l,a,b,P}=setup();P.shown=[b,a];
  for(let i=0;i<3;i++)assert.throws(()=>l.audit(),mismatch,'audit '+i);
  assert.throws(()=>l.close(),mismatch);assert.equal(l.closeOutcome().disposition,'FAILED');
});
test('delta finding 5, controls: after a failed pass, a real version bump passes; a revoked grant that is restored passes; ELIGIBLE',()=>{
  const {l,c,vp,P,Q}=setup();Q.armed=true;assert.throws(()=>l.audit(),e=>e===Q.fault);
  P.shown=[c];vp.bump();l.audit();l.sample();
  const w=dedicatedBuffer(32),vo=new BackingVersion(),vd=new BackingVersion();let owner=[w];
  l.registerCounted('owner',()=>owner,()=>vo.value,'tables');l.registerCounted('dependent',()=>[w.subarray(1,5)],()=>vd.value,'tables');l.sample();
  owner=[];vo.bump();assert.throws(()=>l.sample(),e=>e?.message==='OWNER_LEDGER_SHARED_BACKING','the revoked grant is refused');
  owner=[w];vo.bump();l.sample();l.audit();l.close();assert.equal(l.closeOutcome().disposition,'ELIGIBLE');
});
