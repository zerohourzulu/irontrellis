// MEM-01 Stage 3A, Coordinator sweep (18 Nov 2026; Builder's coding agent), gateway provider: the generic stable-order check
// (core test support stable-order.mjs) over the gateway connection's counted provider: re-borrowing and releasing stores
// that stay borrowed (the set unchanged) and samples (access only) never reorder its enumeration without moving its counter.
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import {OwnerMemoryLedger} from '../../core/dist/owner-memory-ledger.js';
import {dedicatedBuffer} from '../../core/dist/staging-buffer.js';
import {recordingLedgerClass,checkStable} from '../../core/test/support/stable-order.mjs';
import {withCommandBufferAccounting,borrowCommandBuffers,connectCommandBuffers} from '../dist/command-buffer-accounting.js';

const Recording=recordingLedgerClass(OwnerMemoryLedger);
test('stable order: the gateway command-buffer provider keeps its enumeration under samples and under borrows that keep its set',()=>{
  const l=new Recording({stage3A:true});
  withCommandBufferAccounting(()=>{const d=connectCommandBuffers(l),stores=[dedicatedBuffer(16),dedicatedBuffer(24),dedicatedBuffer(32)],held=stores.map(s=>borrowCommandBuffers([s]));
    assert.ok(l.providers.has('gatewayCommandBuffers'));
    for(let round=0;round<5;round++){
      checkStable(l.providers,()=>{l.sample();l.sample();},{accessOnly:true});
      checkStable(l.providers,()=>{for(const s of [stores[2],stores[0],stores[1]]){const r=borrowCommandBuffers([s,s.subarray(1)]);r();}},{accessOnly:false});
    }
    for(const r of held)r();d();return {};});
});
