import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {dedicatedBuffer} from '../src/staging-buffer.ts';
import {installObserver,compareLines,caps} from './support/mem52/observer.mjs';

test('independent full-store sums, alias identity, copy overlap and released staging',()=>{
  const ob=installObserver(), owner=new OwnerMemoryLedger({stage3A:true});
  const counts={events:1,stateRecords:2,migratedPrefixEvents:0,indexEntries:0,plannedPositions:0,admissions:0,largestBody:10};
  try {
    let table=dedicatedBuffer(1024);
    owner.register('rows',()=>[table,table.subarray(0,8)],'tables');
    const first=ob.boundary(owner,'before-growth',counts);
    const next=dedicatedBuffer(2048);
    owner.withScratch('',[next],()=>{table=next;},'tables');
    owner.withScratch('xy',[dedicatedBuffer(64)],()=>{},'staging');
    const second=ob.boundary(owner,'after-growth',counts);
    assert.equal(first.bytes.tables,1024);
    assert.equal(second.interval.tables,3072);
    assert.equal(second.bytes.tables,2048);
    assert.notEqual(first.stores[0][0],second.stores[0][0]);
    assert.equal(second.charged.staging,0);
    assert.equal(second.interval.staging,68);
    assert.equal(caps('pass',counts).staging,30);
    assert.equal(ob.failures()['cap/staging'].count,1);
    assert.deepEqual(compareLines(first.bytes,{...first.bytes,tables:8}),['tables']);
    const same=ob.boundary(owner,'again',counts);
    assert.deepEqual(second.stores,same.stores);
    assert.equal(same.interval.staging,0);
    assert.deepEqual(Object.keys(ob.failures()),['cap/staging']);
  } finally {owner.close();ob.clear();}
});
