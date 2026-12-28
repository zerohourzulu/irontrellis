import "../../../scripts/test-runner-only.mjs"; import {chargeAppend} from './support/mem52/charged-append.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
const {OwnerMemoryLedger} = await import('../src/owner-memory-ledger.ts');
const {CompactRecordStore} = await import('../src/s1/compact-record-store.ts');
const {canonicalRecordText, leafOf, measuredRecord, withRecordLeaf} = await import('../src/state-records.ts');

test('record sizing counts plain UTF-8 spans without emitting their code points', t => {
  const plain = 'plain span with accented é';
  const record = { text: [plain, 'quote" and tab\t and astral 🦊'], values: [Number.MIN_SAFE_INTEGER, 0.125] };
  const expected = Buffer.from(canonicalRecordText(record));
  const codePointAt = String.prototype.codePointAt;
  const toBigInt = BigInt;
  let visits = 0;
  let conversions = 0;
  const visitor = t.mock.method(String.prototype, 'codePointAt', function(index) {
    if (this === plain) visits++;
    return codePointAt.call(this, index);
  });
  const converter = t.mock.method(globalThis, 'BigInt', value => {
    if (typeof value === 'number') conversions++;
    return toBigInt(value);
  });
  const decimalScopes = [];
  try {
    const measured = measuredRecord(record, (decimal, use) => {
      decimalScopes.push(decimal);
      use();
    });
    assert.equal(measured.bytes, expected.length);
    assert.equal(measured.decimalBytes, 10);
    assert.equal(visits, 0, 'plain UTF-8 sizing does not emit bytes');
    const bytes = [];
    measured.visit(value => bytes.push(value));
    assert.deepEqual(Buffer.from(bytes), expected);
    assert.equal(conversions, 0, 'safe integers are emitted directly in both passes');
    assert.deepEqual(decimalScopes, ['0.125', '0.125']);
  } finally {
    converter.mock.restore();
    visitor.mock.restore();
  }
});

test('a detached leaf bounds its own hash without starting the staging allowance for an event', t => {
  const ledger = new OwnerMemoryLedger({stage3A:true});
  t.after(() => ledger.close());
  const record = {id:'agent:0', v:7};
  const bytes = Buffer.byteLength(canonicalRecordText(record));
  const check = leaf => assert.deepEqual(Buffer.from(leaf), Buffer.from(leafOf('agent','agent:0',record)));
  withRecordLeaf(ledger,'agent','agent:0',record,check);
  assert.equal(ledger.stagingCap,undefined);
  ledger.noteRecordBody(1);
  withRecordLeaf(ledger,'agent','agent:0',record,check);
  assert.equal(ledger.stagingCap,3*bytes);
  assert.equal(ledger.currentStagingBytes(),0);
});

for (const options of [{stage3A: true}, {boundedStaging: true}]) {
  for (const bodyBudgetBytes of [0, 1024 * 1024]) {
    test('record encoding with a live overlay, ' + JSON.stringify({options, bodyBudgetBytes}), () => {
      const ledger = new OwnerMemoryLedger(options);
      const store = new CompactRecordStore({memoryLedger: ledger, bodyBudgetBytes});
      ledger.registerCounted('rows', () => store.privateTableBuffers(), () => store.tableBackingVersion, 'tables');
      ledger.registerCounted('bodies', () => store.privateBodyBuffers(), () => store.bodyBackingVersion, 'bodiesInMemory');
      let overlay = 122;
      ledger.registerTextBound('pending', () => overlay, 'staging');
      try {
        let largest = 0;
        for (const value of ['a'.repeat(2240), 'ñ界😀'.repeat(350), 'a'.repeat(20017), 'tiny']) {
          const body = {text: value}, key = 'stored-🦊';
          largest = Math.max(largest, Buffer.byteLength(canonicalRecordText(body)));
          store.put('agent', key, body);
          assert.deepEqual(store.get('agent', key), body);
          assert.deepEqual(Buffer.from(store.leaf('agent', key)), Buffer.from(leafOf('agent', key, body)));
          const seen = ledger.classifiedAllocationSamples();
          assert.ok(seen.bufferAndTextPeaks.staging <= 3 * largest);
          assert.equal(seen.bufferAndTextBounds.staging, overlay);
        }
        overlay = 0;
        assert.equal(ledger.classifiedAllocationSamples().bufferAndTextBounds.staging, 0);
      } finally { store.close(); ledger.close(); }
    });
  }
}

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';
const {WorkFile} = await import('../src/s1/work-file.ts');
const {openHeldHistoryFacts} = await import('../src/history-facts-held-owner.ts');
const {installObserver, paged} = await import('./support/mem52/observer.mjs');

// Complete record envelopes (including superseded rows), hashed in H10 write order.
const signedCases = [
  ['signed-regression', 2667, '578bdac4279b48be8665e898e548949b6f982cf03422fa4641f588c76330ef3d'],
  ['signed-appointment', 3940, '78f9e0340d3380c4e80af2d90275a32da18d7ea6925fec3d94e8db353c209d5b'],
  ['signed-agent', 2895, '43cfb6bae9bc4cf899aef62e7141f2b6d806465153d8f4d7ee74a5106a0550fd'],
];
for (const [fixture, size, expected] of signedCases) {
  for (const disk of [true, false]) test(fixture + (disk ? ' paged' : ' resident'), t => {
    const budgets = disk ? paged : {};
    const commits = [];
    const observer = installObserver({budgets, emit(row) {
      if (row.phase === 'commit') commits.push([row.interval.staging, row.caps.staging, row.charged.staging]);
    }});
    t.after(() => observer.clear());
    const hash = createHash('sha256');
    let insidePut = false, bytes = 0, store;
    const put = CompactRecordStore.prototype.put, append = WorkFile.prototype.append;
    t.mock.method(CompactRecordStore.prototype, 'put', function (...args) {
      insidePut = true; store = this;
      try { return put.apply(this, args); } finally { insidePut = false; }
    });
    t.mock.method(WorkFile.prototype, 'append', function (payload) {
      if (disk && insidePut) { hash.update(payload); bytes += payload.length; }
      return append.call(this, payload);
    });
    const parent = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'record-caps-'));
    const file = new URL('./fixtures/mem52/' + fixture + '/history.jsonl', import.meta.url);
    const fd = fs.openSync(file, 'r'), pin = fs.readFileSync(new URL(file.href + '.head'));
    const ledger = new OwnerMemoryLedger({stage3A: true});
    const probe = chargeAppend(ledger);
    let facts;
    try {
      facts = openHeldHistoryFacts({history: {fd, size: fs.fstatSync(fd).size},
        companions: {pin: {bytes: pin, label: 'pin'}}, witness: false},
      {workParent: parent, memoryLedger: ledger, storeOptions: {...budgets, tempParent: parent}});
      assert.deepEqual({...facts.identity().head}, JSON.parse(pin).attestation.head);
      assert.equal(facts.identity().pinnedHeadStatus, 'MATCHES');
      assert.equal(commits.length, facts.identity().head.position + 1);
      for (const [peak, cap, staging] of commits) {
        assert.ok(peak <= cap, JSON.stringify(commits));
        assert.equal(staging, 0);
      }
      assert.equal(probe.comparisons.length, commits.length);
      assert.ok(probe.hashInputs > 0);
      assert.ok(probe.eventHashInputs.buffers > 0 && probe.eventHashInputs.staging > 0);
      if (!disk) {
        const slabs = [...store.privateBodyBuffers()];
        assert.equal(slabs.length, 1);
        assert.ok(slabs[0].subarray(size).every(byte => byte === 0));
        hash.update(slabs[0].subarray(0, size)); bytes = size;
      }
      assert.equal(bytes, size);
      assert.equal(hash.digest('hex'), expected);
      t.diagnostic(JSON.stringify({fixture, disk, commits, bytes, comparisons: probe.comparisons, chargedHashInputs: probe.hashInputs, eventHashInputs: probe.eventHashInputs, sha256: expected}));
    } finally {
      probe.close(); facts?.close(); ledger.close(); fs.closeSync(fd); fs.rmSync(parent, {recursive: true, force: true});
    }
  });
}

for (const resident of [true, false]) for (const marker of [true, false]) {
  test('bigint sizing at zero headroom, resident=' + resident + ' marker=' + marker, t => {
    const value = (1n << 255n) - 1n, spelling = value.toString();
    const record = {n: marker ? {'$continuity.bigint': spelling} : value};
    const ledger = new OwnerMemoryLedger({stage3A: true});
    const store = new CompactRecordStore({memoryLedger: ledger, bodyBudgetBytes: resident ? 2**20 : 0});
    ledger.registerCounted('rows', () => store.privateTableBuffers(), () => store.tableBackingVersion, 'tables');
    ledger.registerCounted('bodies', () => store.privateBodyBuffers(), () => store.bodyBackingVersion, 'bodiesInMemory');
    const key = 'address-needs-another-class', cap = 3 * Buffer.byteLength(canonicalRecordText(record));
    let overlay = 0;
    try {
      store.put('agent', 'warm', {n: 0});
      overlay = cap - Buffer.byteLength('agent\0'+key);
      ledger.registerTextBound('pending', () => overlay, 'staging');
      const stringify = t.mock.method(BigInt.prototype, 'toString');
      try {
        ledger.withStableBacking(() => store.put('agent', key, record));
        assert.equal(stringify.mock.callCount(), 0, 'sizing and writing materialized decimal text');
      } finally { stringify.mock.restore(); }
      assert.equal(ledger.currentStagingBytes(), overlay);
      assert.equal(ledger.classifiedAllocationSamples().bufferAndTextPeaks.staging, cap);
      overlay = 0;
      assert.equal(ledger.currentStagingBytes(), 0);
      assert.equal(canonicalRecordText(store.get('agent', key)), canonicalRecordText(record));
    } finally { store.close(); ledger.close(); }
  });
}

test('a dedicated lookup slot leaves zero room for an encoding slot', () => {
  const ledger = new OwnerMemoryLedger({stage3A: true});
  const store = new CompactRecordStore({memoryLedger: ledger, bodyBudgetBytes: 0});
  ledger.registerCounted('rows', () => store.privateTableBuffers(), () => store.tableBackingVersion, 'tables');
  ledger.registerCounted('bodies', () => store.privateBodyBuffers(), () => store.bodyBackingVersion, 'bodiesInMemory');
  try {
    store.put('agent', 'warm', {n: 0});
    const key = 'address-needs-another-class', record = {n: 42, pad: 'abcdef'};
    const cap = 3 * Buffer.byteLength(canonicalRecordText(record));
    let live = cap - Buffer.byteLength('agent\0' + key);
    ledger.registerTextBound('pending', () => live, 'staging');
    // Pin the pool. The longer key needs a new size class and gets a dedicated fallback.
    ledger.withStableBacking(() => store.put('agent', key, record));
    assert.equal(ledger.classifiedAllocationSamples().bufferAndTextPeaks.staging, cap);
    live = 0;
    assert.equal(ledger.classifiedAllocationSamples().bufferAndTextBounds.staging, 0);
    assert.deepEqual(store.get('agent', key), record);
    assert.deepEqual(Buffer.from(store.leaf('agent', key)), Buffer.from(leafOf('agent', key, record)));
  } finally { store.close(); ledger.close(); }
});

test('a checked packet reuses and restores the lookup when staging is full', async t => {
  const {SourceIntentIndex}=await import('../src/source-intent-index.ts');
  const ledger=new OwnerMemoryLedger({stage3A:true});
  const parent=fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'full-staging-'));
  const guard=()=>{},index=new SourceIntentIndex(parent,ledger,guard,guard,guard,undefined,{resident:false});
  t.after(()=>{index.close();ledger.close();fs.rmSync(parent,{recursive:true,force:true});});
  const cap=324;let live=cap;
  ledger.noteRecordBody(cap/3);
  ledger.registerTextBound('existing staging',()=>live,'staging');
  const key='lookup:𝄞',value='"\\'.repeat(256);
  try {
    index.set(key,value);
    assert.equal(index.get(key),value);
    assert.equal(index.file.read(0,index.file.length).toString(),JSON.stringify([key,value]));
    assert.equal(ledger.classifiedAllocationSamples().bufferAndTextPeaks.staging,cap);
  } finally {live=0;}
});

test('mixed logical updates release each lookup before the next removal or insertion', async t => {
  const {PendingLogicalMap, pendingRowCost} = await import('../src/pending-logical-map.ts');
  const {tmpdir} = await import('node:os');
  const ledger = new OwnerMemoryLedger({stage3A:true});
  const pending = new PendingLogicalMap(tmpdir(),ledger);
  t.after(() => { pending.close(); ledger.close(); });
  ledger.noteRecordBody(1000);
  ledger.registerTextBound('pending', () => pending.textBytes, 'staging');
  const fields = (row) => row.name.length + row.key.length;
  const rows = [[true,false],[true,true],[false,true],[true,false]].map(([present,wasPresent],i) =>
    ({name:'namespace',key:'key'+i,present,wasPresent,sequence:i}));
  const keys = rows.map(row => JSON.stringify([row.name,row.key]));
  const costs = rows.map((row,i) => pendingRowCost(keys[i],row));
  for (const [i,row] of rows.entries()) pending.set(keys[i],row);
  assert.equal(pending.spills,0);
  const visits = [];
  pending.publish(
    row => visits.push(['remove',row.key,ledger.currentStagingBytes()]),
    row => visits.push(['insert',row.key,ledger.currentStagingBytes()]));
  const f = fields(rows[0]);
  assert.deepEqual(visits,[
    ['remove','key1',2*(f+costs[1]+costs[2]+costs[3])],
    ['remove','key2',2*(2*f+costs[2]+costs[3])],
    ['insert','key0',2*3*f],['insert','key1',2*2*f],['insert','key3',2*f]]);
  assert.equal(pending.spills,0);
  assert.equal(ledger.currentStagingBytes(),0);
});

test('row admission accounts for external backing before using the remaining record allowance', async t => {
  const {PendingLogicalMap} = await import('../src/pending-logical-map.ts');
  const {tmpdir} = await import('node:os');
  const ledger = new OwnerMemoryLedger({stage3A:true});
  const pending = new PendingLogicalMap(fs.realpathSync(tmpdir()),ledger);
  t.after(() => { pending.close(); ledger.close(); });
  ledger.noteRecordBody(1000);
  ledger.registerTextBound('pending', () => pending.textBytes, 'staging');
  const add = i => {
    const row = {name:'ns',key:'x'.repeat(90)+i,present:true,wasPresent:false,sequence:i};
    pending.set(JSON.stringify([row.name,row.key]),row);
  };
  for (let i=0;i<4;i++) add(i);
  assert.equal(pending.spills,0);
  const {dedicatedBuffer} = await import('../src/staging-buffer.ts');
  const external = dedicatedBuffer(400);
  ledger.withScratch('',[external],() => { add(4); assert.equal(pending.spills,1); },'staging');
  pending.clear();
  assert.equal(ledger.currentStagingBytes(),0);
});

test('a spilled pair round-trips six-byte control escapes through admission and publication', async t=>{
  const {PendingLogicalMap}=await import('../src/pending-logical-map.ts');
  const parent=fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'pending-controls-'));
  const ledger=new OwnerMemoryLedger({stage3A:true}),pending=new PendingLogicalMap(parent,ledger);
  t.after(()=>{pending.close();ledger.close();fs.rmSync(parent,{recursive:true,force:true});});
  ledger.registerTextBound('pending',()=>pending.textBytes,'staging');
  ledger.noteRecordBody(1024);
  const rows=[{name:'\u0001'.repeat(256),key:'"'},{name:'\\',key:'\u001f'.repeat(246)}]
    .map((fields,i)=>({...fields,sequence:i,present:true,wasPresent:false}));
  for(const row of rows){
    pending.prepareWrite(row.name,row.key);
    pending.setFields(row);
    assert.deepEqual(pending.getFields(row.name,row.key),row);
  }
  assert.equal(pending.spills,1);
  const inserts=[];
  pending.publish(()=>assert.fail('unexpected removal'),row=>{
    assert.equal(pending.textBytes,2*(row.name.length+row.key.length+3));
    inserts.push({...row});
  });
  assert.deepEqual(inserts,rows);
  assert.ok(ledger.classifiedAllocationSamples().bufferAndTextPeaks.staging<=ledger.stagingCap);
});

test('a zero-room publication with no lookup slot stays inside the staging cap', async t=>{
  const {writeJsonPacket}=await import('../src/json-packet.ts');
  const parent=fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'publish-byte-'));
  const ledger=new OwnerMemoryLedger({stage3A:true});
  const file=new WorkFile({tempParent:parent,memoryLedger:ledger});
  t.after(()=>{try{file.close();}finally{ledger.close();fs.rmSync(parent,{recursive:true,force:true});}});
  ledger.noteRecordBody(8);
  const cap=ledger.stagingCap,packet=['界','"\\',0];
  ledger.registerTextBound('active publisher',()=>cap,'staging');
  assert.equal(ledger.stagingRoom(),0);
  const result=writeJsonPacket(file,ledger,packet);
  const raw=Buffer.from(JSON.stringify(packet));
  assert.deepEqual(file.read(result.offset,result.bytes),raw);
  assert.equal(result.sha256,createHash('sha256').update(raw).digest('hex'));
  assert.equal(ledger.classifiedAllocationSamples().bufferAndTextPeaks.staging,cap);
});

test('getFields finds an existing noncompact spill after a body establishes the cap', async t=>{
  const {PendingLogicalMap,PENDING_UNITS}=await import('../src/pending-logical-map.ts');
  const parent=fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'late-cap-'));
  const ledger=new OwnerMemoryLedger({stage3A:true}),pending=new PendingLogicalMap(parent,ledger);
  t.after(()=>{try{pending.close();}finally{ledger.close();fs.rmSync(parent,{recursive:true,force:true});}});
  const row={name:'actors',key:'a',present:true,wasPresent:false,sequence:0};
  pending.setFields(row);
  pending.set('oversized',{...row,key:'q'.repeat(PENDING_UNITS)});
  assert.equal(pending.spills,1);
  assert.equal(ledger.stagingCap,undefined);
  ledger.noteRecordBody(1);
  assert.deepEqual(pending.getFields(row.name,row.key),row);
  assert.equal(pending.getFields('absent','a'),undefined);
});
