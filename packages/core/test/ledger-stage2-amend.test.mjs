// MEM-01 Stage 2 AMEND (Builder, 18 Nov 2026): Astra's Stage 2 review 20261118T024202Z, item 1. Step 2A's reusable
// line list must not hold a scratch buffer after a sample that threw part-way through filling it.
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import v8 from 'node:v8';
import vm from 'node:vm';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
v8.setFlagsFromString('--expose-gc');
const gc=vm.runInNewContext('gc');
// A WeakRef keeps its target alive until the end of the job that last dereferenced it, so each try first yields to a
// new task, then collects, then dereferences.
async function collected(ref){for(let i=0;i<6;i++){await new Promise(r=>setTimeout(r,5));gc();if(ref.deref()===undefined)return true;}return false;}
test('control: the collection check sees a plain unreferenced buffer go',async()=>{const ref=(()=>new WeakRef(new ArrayBuffer(64)))();assert.ok(await collected(ref));});
function throwingSample(ledger){
  // One plain scratch buffer, then a row whose .buffer getter answers the first read (the distinct-buffer walk) and
  // throws on the second (the line-list fill, after the plain buffer was already put in the list).
  let ab=new ArrayBuffer(64);const ref=new WeakRef(ab);let reads=0;
  const bad={get buffer(){if(++reads>=2)throw Error('READ_FAILED');return new ArrayBuffer(8);}};
  assert.throws(()=>ledger.withScratch('',[new Uint8Array(ab),bad],()=>{}),/READ_FAILED/);
  ab=undefined;return ref;
}
test('Stage 2 AMEND 1: a sample that throws while filling the 2A line list leaves no scratch buffer held',async()=>{
  for(let run=0;run<3;run++){const l=new OwnerMemoryLedger();const ref=throwingSample(l);assert.ok(await collected(ref),'run '+run+': the scratch buffer is still reachable from the ledger after the throw');}
});
test('Stage 2 AMEND 1: the ledger stays usable after that throw (the next sample succeeds, no scratch left)',()=>{
  const l=new OwnerMemoryLedger();throwingSample(l);const s=l.sample();assert.equal(s.activeScratchScopes,0);assert.equal(s.activeScratchBackingBytes,0);
});
