// MEM-01 Stage 3A, fix M7 of the blind review 3A-01 (Builder's coding agent, 18 Nov 2026), gateway rows. Ruling D7: a ledger
// without the private stage-3A option connected to a command scope registers the command buffers exactly as before 3A
// (registerDynamic): its provider is walked at every capture (three samples after the connection, three walks), as at
// aa004ae. The option-off rows use only APIs present at aa004ae and pass there unchanged. The stage-3A connection keeps
// the counted provider (last row).
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import {OwnerMemoryLedger} from '../../core/dist/owner-memory-ledger.js';
import * as staging from '../../core/dist/staging-buffer.js';
import {withCommandBufferAccounting,borrowCommandBuffers,connectCommandBuffers} from '../dist/command-buffer-accounting.js';

/** Records which registration the connection used and counts every walk of the command-buffer provider. */
function watch(ledger){const log=[],walks={n:0};let depth=0;
  for(const m of ['registerCounted','registerDynamic','registerVersioned','register']){const original=ledger[m];ledger[m]=function(name,provider,...rest){if(name==='gatewayCommandBuffers'&&depth===0){log.push(m);const inner=provider;provider=function*(){walks.n++;yield* inner();};}depth++;try{return original.call(this,name,provider,...rest);}finally{depth--;}};}
  return {log,walks};}
/** A whole store the test build accepts (dedicatedBuffer where it exists; aa004ae has no origin check). */
const store=n=>typeof staging.dedicatedBuffer==='function'?staging.dedicatedBuffer(n):new Uint8Array(n);

test('M7 option off: the connection registers registerDynamic, as before 3A, and its provider is walked at each of three samples',()=>{
  const l=new OwnerMemoryLedger(),w=watch(l);
  withCommandBufferAccounting(()=>{const disconnect=connectCommandBuffers(l),buffer=store(32),release=borrowCommandBuffers([buffer]);
    const before=w.walks.n;for(let i=0;i<3;i++)assert.equal(l.sample().trackedOwnedBackingBytes,32);
    assert.equal(w.walks.n-before,3,'three samples, three walks');release();disconnect();return {};});
  assert.deepEqual(w.log,['registerDynamic']);
});
test('M7 option off: the same three samples right after the connection (no borrow) walk the provider three times',()=>{
  const l=new OwnerMemoryLedger(),w=watch(l);
  withCommandBufferAccounting(()=>{const disconnect=connectCommandBuffers(l);const before=w.walks.n;l.sample();l.sample();l.sample();assert.equal(w.walks.n-before,3);disconnect();return {};});
  assert.deepEqual(w.log,['registerDynamic']);
});
test('M7 stage-3A ledger: the connection keeps the counted provider (registerCounted)',()=>{
  const l=new OwnerMemoryLedger({stage3A:true}),w=watch(l);
  withCommandBufferAccounting(()=>{const disconnect=connectCommandBuffers(l);l.sample();disconnect();return {};});
  assert.deepEqual(w.log,['registerCounted']);
});
