// MEM-01 Stage 3A, fix H4 of the blind review 3A-01 (Builder's coding agent, 18 Nov 2026), gateway rows. PSEUDOCODE-06 A1:
// "Bare gateway {buffer} records refer to a live checked borrow. A bare record alone supplies no grant." Before: a bare
// record naming a dedicated store was accepted at the borrow on its origin alone, and dropping the last whole grant while a
// subview borrow kept the store referenced moved no counter, so a connected ledger kept certifying the orphaned subview.
// Now the bare record needs a live whole (this batch or a live grant), the connection shows its granted wholes as whole
// views, and losing the last grant moves the counter, so the next sample refuses (OWNER_LEDGER_SHARED_BACKING).
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import {OwnerMemoryLedger} from '../../core/dist/owner-memory-ledger.js';
import {dedicatedBuffer} from '../../core/dist/staging-buffer.js';
import {withCommandBufferAccounting,borrowCommandBuffers,connectCommandBuffers,captureCommandBufferInputs} from '../dist/command-buffer-accounting.js';

const shared=e=>e instanceof Error&&e.message==='OWNER_LEDGER_SHARED_BACKING'&&e.code===undefined&&e.detail===undefined;

test('H4 gateway borrow: a bare record alone is refused before anything is counted; under a live whole borrow (same batch or earlier) it is accepted',()=>{
  const out=withCommandBufferAccounting(()=>{const w=dedicatedBuffer(24);
    assert.throws(()=>borrowCommandBuffers([{buffer:w.buffer}]),shared,'bare alone');
    const r1=borrowCommandBuffers([w]),r2=borrowCommandBuffers([{buffer:w.buffer}]);r2();r1();
    borrowCommandBuffers([{buffer:w.buffer},w])();return {};});
  assert.equal(captureCommandBufferInputs(out).peakBytes,24);
});
test('H4 gateway connection: releasing the last whole grant while a subview borrow still holds the store moves the counter; the connected ledger refuses at once',()=>{
  const l=new OwnerMemoryLedger({stage3A:true});
  withCommandBufferAccounting(()=>{const disconnect=connectCommandBuffers(l),w=dedicatedBuffer(40);
    const whole=borrowCommandBuffers([w]),part=borrowCommandBuffers([w.subarray(4,12)]);assert.equal(l.sample().trackedOwnedBackingBytes,40);
    assert.throws(()=>whole(),shared,'the release notification samples: the orphaned subview has no live whole');
    part();disconnect();return {};});
});
test('H4 gateway healthy: a subview released before its whole, and a whole borrowed twice, stay accepted',()=>{
  const l=new OwnerMemoryLedger({stage3A:true});
  withCommandBufferAccounting(()=>{const disconnect=connectCommandBuffers(l),w=dedicatedBuffer(40);
    const a=borrowCommandBuffers([w]),b=borrowCommandBuffers([w]),part=borrowCommandBuffers([w.subarray(1)]);
    part();a();assert.equal(l.sample().trackedOwnedBackingBytes,40);b();assert.equal(l.sample().trackedOwnedBackingBytes,0);disconnect();return {};});
});
