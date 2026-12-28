// MEM-01 Stage 3A, fix H4 of the blind review 3A-01 (Builder's coding agent, 18 Nov 2026). DESIGN-06 3A; PSEUDOCODE-06 A1
// (validate; "Issue and revoke whole-owner grants at provider installation, buffer-set mutation and removal"; "Bare gateway
// {buffer} records refer to a live checked borrow. A bare record alone supplies no grant.") and A2 (dense: compare
// enumerated identities ... against the skipped snapshot); RULINGS-06 S3-03; 3A note R05/R08. Rows, each on a stage-3A
// ledger in the test build: a failed sample followed by a retry; an unchanged provider across a whole-owner release
// (scratch scope end; another provider dropping the whole); a bare record with and without a live owner (ledger and
// gateway-free); a pure reorder with unchanged totals in dense mode. Option-off ledgers keep today's behavior (last row).
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {dedicatedBuffer} from '../src/staging-buffer.ts';
import {BackingVersion} from '../src/backing-version.ts';
import {setLedgerSeamsForTests} from './support/seams-live.mjs';

const shared=e=>e instanceof Error&&e.message==='OWNER_LEDGER_SHARED_BACKING'&&e.code===undefined&&e.detail===undefined;
const mismatch=e=>e instanceof Error&&e.message==='OWNER_LEDGER_AUDIT_MISMATCH';
const ledger3a=()=>new OwnerMemoryLedger({stage3A:true});
const poolView=s=>{const b=Buffer.from(s);assert.ok(b.byteLength<b.buffer.byteLength,'a pool subview');return b;};
const restoreSeams=()=>setLedgerSeamsForTests(process.env.IRONTRELLIS_TEST_LEDGER_DENSE_AUDIT==='1'?{denseAudit:true}:undefined);

test('H4 retry: a counted provider whose view is refused stays refused on the retry (its unvalidated record is not trusted by a skip)',()=>{
  const l=ledger3a(),v=new BackingVersion(),shown=[poolView('aaaa')];l.registerCounted('p',()=>shown,()=>v.value,'buffers');
  assert.throws(()=>l.sample(),shared,'first sample');
  assert.throws(()=>l.sample(),shared,'the retry reads and validates the provider again');
  assert.throws(()=>l.sample(),shared,'and again');
});
test('H4 revocation by a scratch scope end: an unchanged counted provider whose subview relied on the scope\'s whole is refused at the next sample',()=>{
  const l=ledger3a(),w=dedicatedBuffer(32),v=new BackingVersion(),sub=[w.subarray(0,4)];
  l.withScratch('',[w],()=>{l.registerCounted('dependent',()=>sub,()=>v.value,'buffers');l.sample();});
  assert.throws(()=>l.sample(),shared,'the scope that granted the whole has ended');
});
test('H4 revocation by another provider: an unchanged counted provider whose subview relied on a whole another provider dropped is refused',()=>{
  const l=ledger3a(),w=dedicatedBuffer(32),va=new BackingVersion(),vb=new BackingVersion();let owner=[w];const sub=[w.subarray(8,12)];
  l.registerCounted('owner',()=>owner,()=>va.value,'tables');l.registerCounted('dependent',()=>sub,()=>vb.value,'tables');l.sample();l.sample();
  owner=[];va.bump();
  assert.throws(()=>l.sample(),shared,'the owner dropped the whole; the unchanged dependent is checked again');
});
test('H4 bare records: a bare record alone is refused; with a live whole owner (a provider, a scratch scope) it is accepted',()=>{
  const alone=ledger3a();alone.register('bare',()=>[{buffer:dedicatedBuffer(24).buffer}],'buffers');assert.throws(()=>alone.sample(),shared);
  const w=dedicatedBuffer(24),withOwner=ledger3a();withOwner.register('owner',()=>[w],'buffers');withOwner.register('bare',()=>[{buffer:w.buffer}],'buffers');
  assert.equal(withOwner.sample().trackedOwnedBackingBytes,24,'one store, counted once');
  const s=dedicatedBuffer(16),scoped=ledger3a();
  assert.throws(()=>scoped.withScratch('',[{buffer:s.buffer}],()=>assert.fail('must not run')),shared,'a bare scratch record alone');
  assert.equal(scoped.withScratch('',[s],()=>scoped.withScratch('',[{buffer:s.buffer}],()=>'live')),'live','a bare scratch record under its live whole');
});
test('H4 dense: a pure reorder of two stores with the same version, sizes and line is a mismatch (OWNER_LEDGER_AUDIT_MISMATCH)',()=>{
  setLedgerSeamsForTests({denseAudit:true});
  try{const l=ledger3a(),a=dedicatedBuffer(13),b=dedicatedBuffer(11),v=new BackingVersion();let shown=[a,b];
    l.registerCounted('p',()=>shown,()=>v.value,'tables');l.sample();l.sample();
    shown=[b,a];assert.throws(()=>l.sample(),mismatch);
    const audit=ledger3a();let order=[a,b];audit.registerCounted('p',()=>order,()=>v.value,'tables');audit.sample();order=[b,a];assert.throws(()=>audit.audit(),mismatch,'the audit compares the order too');}
  finally{restoreSeams();}
});
test('H4 healthy controls: an owner and its dependent both live; a reorder that moves the version; a same-order unchanged provider in dense mode',()=>{
  setLedgerSeamsForTests({denseAudit:true});
  try{const l=ledger3a(),w=dedicatedBuffer(32),a=dedicatedBuffer(5),b=dedicatedBuffer(7),va=new BackingVersion(),vb=new BackingVersion();let shown=[a,b];
    l.registerCounted('owner',()=>[w],()=>va.value,'tables');l.registerCounted('dependent',()=>[w.subarray(1,3)],()=>va.value,'tables');l.registerCounted('pair',()=>shown,()=>vb.value,'tables');
    l.sample();l.sample();shown=[b,a];vb.bump();l.sample();l.sample();l.audit();assert.equal(l.sample().trackedOwnedBackingBytes,44);}
  finally{restoreSeams();}
});
test('H4 option off (D7): bare records, revoked dependencies and the head dense comparison are unchanged',()=>{
  setLedgerSeamsForTests({denseAudit:true});
  try{const l=new OwnerMemoryLedger(),a=dedicatedBuffer(13),b=dedicatedBuffer(11),v=new BackingVersion();let shown=[a,b];
    l.register('bare',()=>[{buffer:dedicatedBuffer(24).buffer}],'buffers');l.registerCounted('p',()=>shown,()=>v.value,'tables');l.sample();shown=[b,a];l.sample();}
  finally{restoreSeams();}
  const w=dedicatedBuffer(32),off=new OwnerMemoryLedger(),sub=[w.subarray(0,4)],v=new BackingVersion();
  off.withScratch('',[w],()=>{off.registerCounted('dependent',()=>sub,()=>v.value,'buffers');off.sample();});off.sample();
});
