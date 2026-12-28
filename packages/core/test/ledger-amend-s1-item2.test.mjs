// MEM-01 AMEND-S1 item 2 (Builder, 18 Nov 2026): Astra's Stage 1 review (20261118T012649Z), item 2.
// Item 2 (DESIGN-02 s2.6): the audit binds routes R5 (settledWorkFileValues), R6 (workFileInputs), close and every
//   8,192nd commit; bare audit() enumerates every provider (changed and unversioned ones are reconciled, not skipped)
//   and adds no sample and no peak; the combined replay loop no longer carries the 8,192-event check.
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {LEDGER,setLedgerSeamsForTests} from '#test-seams';

const here=path.dirname(fileURLToPath(import.meta.url));

// ---- Item 2 ----
/** A versioned provider that changes its buffer set while holding its counter. */
function liar(l){const buffers=[Buffer.alloc(8)];l.registerVersioned('liar',()=>buffers,()=>0,'tables');l.sample();return ()=>buffers.push(Buffer.alloc(8));}

test('item 2: R6 workFileInputs() runs the audit first',()=>{
  const l=new OwnerMemoryLedger(),lie=liar(l);assert.doesNotThrow(()=>l.workFileInputs());
  lie();assert.throws(()=>l.workFileInputs(),/OWNER_LEDGER_AUDIT_MISMATCH/);
});
test('item 2: R5 settledWorkFileValues() runs the audit first',()=>{
  const l=new OwnerMemoryLedger(),lie=liar(l);assert.doesNotThrow(()=>l.settledWorkFileValues());
  lie();assert.throws(()=>l.settledWorkFileValues(),/OWNER_LEDGER_AUDIT_MISMATCH/);
});
test('item 2: close() runs the audit',()=>{
  const l=new OwnerMemoryLedger(),lie=liar(l);lie();assert.throws(()=>l.close(),/OWNER_LEDGER_AUDIT_MISMATCH/);
  const clean=new OwnerMemoryLedger();liar(clean);assert.doesNotThrow(()=>clean.close());
});
for(const counted of [false,true])test(`item 2: every 8,192nd commit runs the audit; the 8,191st does not (${counted?'counted':'versioned'} provider)`,()=>{
  // The dense audit (IRONTRELLIS_TEST_LEDGER_DENSE_AUDIT=1, T-LED-07) would catch the planted change at the first capture;
  // this row is about the commit route alone, so it builds its ledger with the dense audit off and restores the seams.
  const saved={...LEDGER};setLedgerSeamsForTests({...saved,denseAudit:false});let l;try{l=new OwnerMemoryLedger();}finally{setLedgerSeamsForTests(saved);}
  const buffers=[Buffer.alloc(8)];
  if(counted)l.registerCounted('liar',()=>buffers,()=>0,'tables');else l.registerVersioned('liar',()=>buffers,()=>0,'tables');
  for(let i=1;i<=8191;i++){l.begin();l.commit();if(i===8000)buffers.push(Buffer.alloc(8));}
  l.begin();assert.throws(()=>l.commit(),/OWNER_LEDGER_AUDIT_MISMATCH/,'commit 8,192');
});
test('item 2: bare audit() enumerates changed, unversioned and unchanged providers once each, and adds no sample or peak',()=>{
  const l=new OwnerMemoryLedger(),reads={changed:0,plain:0,still:0};let v=0;
  const changed=[Buffer.alloc(8)],plain=[Buffer.alloc(16)],still=[Buffer.alloc(32)];
  l.registerVersioned('changed',function*(){reads.changed++;yield*changed;},()=>v,'tables');
  l.register('plain',function*(){reads.plain++;yield*plain;},'staging');
  l.registerCounted('still',function*(){reads.still++;yield*still;},()=>0,'tables');
  const s0=l.classifiedAllocationSamples();
  const big=Buffer.alloc(1<<20);changed.push(big);v++;plain.push(Buffer.alloc(64));
  for(const k of Object.keys(reads))reads[k]=0;
  l.audit();
  assert.deepEqual(reads,{changed:1,plain:1,still:1},'audit skipped a provider');
  changed.pop();v++;
  const s1=l.classifiedAllocationSamples();
  assert.equal(s1.samples,s0.samples+1,'audit added a sample');
  assert.deepEqual(s1.peaks,{...s0.peaks,staging:s1.current.staging},'audit moved a peak (the 1 MiB buffer was never sampled)');
});
test('item 2: bare audit() still refuses an unchanged versioned provider that yields a resizable buffer',()=>{
  const r=new OwnerMemoryLedger(),ab=new ArrayBuffer(8,{maxByteLength:16});r.registerVersioned('resizable',()=>[new Uint8Array(ab)],()=>0,'tables');r.sample();
  assert.throws(()=>r.audit(),/OWNER_LEDGER_AUDIT_MISMATCH/);
});
test('item 2: source scan: the 8,192 backstop is on the commit route, not in the combined replay loop',()=>{
  const replay=fs.readFileSync(path.join(here,'../src/replay-held-combined-owner.ts'),'utf8');
  assert.ok(!/8191|8192|8_192/.test(replay),'replay loop still carries an 8,192 check');
  assert.equal(replay.match(/planningLedger\.audit\(\)/g)?.length,1,'exactly one explicit audit, at the end of replay');
  const ledger=fs.readFileSync(path.join(here,'../src/owner-memory-ledger.ts'),'utf8');
  assert.ok(/ commit\(\)\{[^\n]*if\(this\.#commits%8192===0\)this\.audit\(\);this\.#sampleQuiet\(\);/.test(ledger),'source pattern missing');
  // 3B commit 5 (re-pinned on purpose): both report entries settle the deferred counter values first, then audit as before.
  assert.ok(/ workFileInputs\(\)\{this\.settle\(\);this\.audit\(\);return this\.#workFileInputs\(\);\}/.test(ledger),'source pattern missing');
  assert.ok(/ settledWorkFileValues\(\)\{this\.settle\(\);this\.audit\(\);const input=this\.#workFileInputs\(\);/.test(ledger),'source pattern missing');
  // 3B commit S2 (D40, re-pinned on purpose): the option-off close ends by closing the ledger's slab pool, after its audit
  // and sample (3B note 01 §2.4); the audit-then-sample order is unchanged. 3B slice-A review M4 (re-pinned on purpose): the
  // audit and sample keep that order and their first error, and the pool teardown is requested after them on every exit.
  assert.ok(/try\{this\.audit\(\);this\.sample\(\);\}catch\(error\)\{failed=true;primary=error;\}\n\s*try\{this\.#closeSlabs\(\);\}/.test(ledger),'close audits before its sample, then requests the pool teardown');
});
