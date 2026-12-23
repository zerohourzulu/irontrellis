import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL, fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { registerHooks } from 'node:module';
import { spawnSync } from 'node:child_process';

const [row, oldTree, currentTree, phase, directory, side] = process.argv.slice(2);
const tree = path.resolve(side === 'H10' ? currentTree : oldTree);
const packages = path.join(tree, 'packages');
const mod = rel => import(pathToFileURL(path.join(packages, rel)).href);
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

function run(phase, dir, side) {
  const child = spawnSync(process.execPath, ['--conditions=irontrellis-test', fileURLToPath(import.meta.url),
    row, oldTree, currentTree, phase, dir, side], {
    encoding: 'utf8', timeout: 180000, env: { ...process.env, IRONTRELLIS_TEST_RUN: 'with-test-seams-v1' },
  });
  console.log(JSON.stringify({ phase, side, stdout: child.stdout, stderr: child.stderr, status: child.status }));
  assert.ifError(child.error);
  return child;
}

function inventory(root) {
  const rows = [];
  function visit(dir) {
    for (const name of fs.readdirSync(dir).sort()) {
      const p = path.join(dir, name), s = fs.lstatSync(p);
      rows.push([path.relative(root, p), s.mode, s.isDirectory() ? 'dir' : sha(fs.readFileSync(p))]);
      if (s.isDirectory()) visit(p);
    }
  }
  visit(root);
  return sha(JSON.stringify(rows));
}

// The publication side file binds the records directory's inode. Rewind its contents in place.
function restore(from, to) {
  fs.mkdirSync(to, { recursive: true, mode: 0o700 });
  fs.chmodSync(to, fs.statSync(from).mode & 0o777);
  for (const name of fs.readdirSync(to)) {
    if (!fs.existsSync(path.join(from, name))) fs.rmSync(path.join(to, name), { recursive: true });
  }
  for (const name of fs.readdirSync(from)) {
    const a = path.join(from, name), b = path.join(to, name), st = fs.lstatSync(a);
    if (st.isDirectory()) restore(a, b);
    else {
      assert.ok(st.isFile());
      fs.copyFileSync(a, b);
      fs.chmodSync(b, st.mode & 0o777);
    }
  }
}

if (!phase) {
  const parent = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), row + '-')));
  const live = path.join(parent, 'case'), seed = path.join(parent, 'seed');
  try {
    assert.equal(run('generate', live, '04aa0cb').status, 0);
    restore(live, seed);
    const digest = inventory(seed);
    const statuses = [];
    const outcomes = [];
    for (const side of ['04aa0cb', 'H10']) {
      restore(seed, live);
      assert.equal(inventory(live), digest);
      console.log(JSON.stringify({ side, seedTreeSha256: digest, historySha256: sha(fs.readFileSync(path.join(live,'history.jsonl'))) }));
      const observed=run('measure', live, side);
      statuses.push(observed.status);
      if (row==='M28' && observed.status===0) {
        const records=observed.stdout.trim().split('\n').map(line=>JSON.parse(line));
        outcomes.push(records.filter(r=>r.recordSha).map(({kind,recordSha,value})=>({kind,recordSha,value})));
      }
    }
    assert.deepEqual(statuses, [0,0]);
    if (row==='M28') { assert.equal(outcomes[0].length,3); assert.deepEqual(...outcomes); }
  } finally { fs.rmSync(parent, { recursive: true, force: true }); }
} else if (phase === 'generate') {
  const { createDemoCase } = await mod('mcp-gateway/dist/demo.js');
  const fixture = await createDemoCase(directory, { versionSet: '2.4', ...(row === 'M70' ? { mode: 'per-call', recordCalls: true } : {}) });
  try {
    if (row === 'M28') {
      const { createGateway } = await mod('mcp-gateway/dist/gateway.js');
      const gateway = await createGateway({ ...fixture.config, local: fixture.local });
      try { assert.equal((await gateway.run('create_incident_ticket', { title: 'Synthetic N7 qualification' })).status, 'RESPONSE_RETAINED'); }
      finally { await gateway.close(); }
      const { packCase } = await mod('mcp-gateway/dist/operations.js');
      assert.equal((await packCase(fixture.configFile)).committed.length, 1);
    }
  } finally { fixture.owner.close(); }
} else {
  const hooks = [], calls = [];
  globalThis.mem52Opening = name => calls.push(name);
  const watch = new Map([
    ['core/dist/history-facts.js','export function openHistoryFacts(input) {'],
    ['core/dist/history-facts-held-owner.js','export function openHeldHistoryFacts(input, options, acquisition = {}) {'],
    ['core/dist/history-facts-prepared-replay.js','export function openPreparedFactsReplay(fd, options, companions) {']
  ]);
  if (side === 'H10') registerHooks({ load(url, context, next) {
    const result = next(url, context);
    if (!url.startsWith(pathToFileURL(packages + '/').href)) return result;
    const file = path.relative(packages, fileURLToPath(url));
    let marker, code;
    if (row === 'M70' && watch.has(file)) {
      marker = watch.get(file);
      code = ' globalThis.mem52Opening(' + JSON.stringify(file) + ');';
    } else if (row === 'M28' && file === 'mcp-gateway/dist/gateway.js') {
      marker = 'const snapshot = rt.shared.inspectOperationStatus(operationId, positions, permissions, request);';
      code = ' globalThis.mem52LiveRow = snapshot.facts;';
    } else return result;
    const source = String(result.source);
    assert.equal(source.split(marker).length, 2, file);
    hooks.push({ file, sha: sha(source) });
    return { ...result, source: source.replace(marker, marker + code) };
  }});
  const { createGateway } = await mod('mcp-gateway/dist/gateway.js');
  const { loadGatewayConfig } = await mod('mcp-gateway/dist/config.js');
  const { config, options } = loadGatewayConfig(path.join(directory,'gateway.json'));
  if (row === 'M70') {
    const gateway = await createGateway(options);
    const seams = await mod('core/test/support/seams-live.mjs');
    const count = seams.STORE_COUNTERS.count, reads = [];
    try {
      seams.resetStoreCountersForTests();
      seams.h2Trace.length=0;
      seams.STORE_COUNTERS.count = (name, amount = 1) => {
        if (name === 'poolPrefixBytes') {
          const bytes = fs.readFileSync(config.historyFile);
          reads.push({ measured: bytes.length, counted: amount, sha: sha(bytes) });
        }
        count(name, amount);
      };
      const result = await gateway.run('read_incident', { document: 'incident' });
      const counters = { ...seams.storeCounters };
      const validations=seams.h2Trace.filter(e=>e.kind==='VALIDATE').map(e=>e.name);
      console.log(JSON.stringify({ side, status: result.status, reads, counters, hooks, calls, validations }));
      assert.equal(result.status, 'FORWARDED');
      assert.equal(counters.poolPrefixHashes, 2);
      assert.equal(reads.length, 2);
      for (const r of reads) assert.equal(r.counted, r.measured);
      assert.equal(counters.poolPrefixBytes, reads.reduce((n, r) => n + r.measured, 0));
      if (side === 'H10') {
        assert.equal(hooks.length, 3); assert.deepEqual(calls, []);
        const {openHistoryFacts}=await mod('core/dist/adapter.js');
        const fd=fs.openSync(config.historyFile,'r');
        try {
          const facts=openHistoryFacts({history:{fd,size:fs.fstatSync(fd).size},witness:false,
            companions:{pin:{bytes:fs.readFileSync(config.historyFile+'.head'),label:'pin'}}});
          facts.close();
        } finally { fs.closeSync(fd); }
        assert.deepEqual(new Set(calls),new Set(watch.keys()));
        console.log(JSON.stringify({positiveControl:calls}));
      }
    } finally { seams.STORE_COUNTERS.count = count; await gateway.close(); }
  } else {
    const packed = path.join(config.storage, 'packed'), indexBytes = fs.readFileSync(path.join(packed,'seg-00000001.index.json'));
    const index = JSON.parse(indexBytes);
    const { openHistoryStore } = await mod('core/dist/store.js');
    const { storageGenerationView } = await mod('core/dist/index.js');
    const store = openHistoryStore(config.historyFile, { inspect: true, witness: false });
    const state = store.state(), operationId = [...state.intentAdmissions.keys()][0];
    const common = { historyId: state.eventHistoryHashes[0], slot: config.storageSlot,
      generationId: storageGenerationView(state, { slot: config.storageSlot, id: config.storageId }).record.generationId,
      head: { position: state.head.position, hash: state.head.hash } };
    store.close();
    const { encodeRecord, RECORD_VERSIONS } = await mod('mcp-gateway/dist/pack-records.js');
    const { loadNamespace, checkAgreement } = await mod('mcp-gateway/dist/packed-namespace.js');
    const gateway = await createGateway(options);
    let control;
    try { control = await gateway.status('create_incident_ticket'); } finally { await gateway.close(); }
    console.log(JSON.stringify({ control, hooks }));
    let bounded, live;
    if (side === 'H10') {
      const source=fs.readFileSync(path.join(packages,'mcp-gateway/src/record-lookup.ts'),'utf8');
      const optionsType=source.match(/export type LookupOptions = Readonly<\{([\s\S]*?)\}>;/)[1].replace(/\/\*[\s\S]*?\*\//g,'');
      const fields=[...optionsType.matchAll(/(\w+)\??\s*:(?!:)/g)].map(m=>m[1]);
      assert.deepEqual(fields,['storage','historyId','lease','allowance','freshAllowance','slot','state']);
      console.log(JSON.stringify({lookupOptionFields:fields,lookupSourceSha:sha(source)}));
      live = globalThis.mem52LiveRow;
      assert.equal(live.intentId, operationId);
      const { openHistoryFacts } = await mod('core/dist/adapter.js');
      const fd = fs.openSync(config.historyFile, 'r');
      try {
        const facts = openHistoryFacts({ history: { fd, size: fs.fstatSync(fd).size }, witness: false,
          companions: { pin: { bytes: fs.readFileSync(config.historyFile + '.head'), label: 'pin' } } });
        try { bounded = facts.recordReads([{ operationId, packedItem: null }]).rows[0].operation; }
        finally { facts.close(); }
      } finally { fs.closeSync(fd); }
      assert.equal(bounded.intentId, operationId);
    }
    const cases = [
      ['removal-intent','seg-00000001.removal-1.json',{ seq: 1, round: 1, storageId: index.storageId,
        segment: { storageId: index.storageId, segmentSha256: index.segmentSha256, indexSha256: '0x' + sha(indexBytes) }, operations: 1, members: 1 }],
      ['marker','retention-marker.json',{ storageId: index.storageId, policy: 'default', pending: null }],
      ['high-water','high-water.json',{ segments: 1 }]
    ];
    for (const [kind, name, fields] of cases) {
      const dest = path.join(packed,name), original = fs.existsSync(dest) ? fs.readFileSync(dest) : null;
      const bytes = encodeRecord(kind, { ...common, version: RECORD_VERSIONS[kind], ...fields });
      fs.writeFileSync(dest, bytes, { mode: 0o600 });
      try {
        const context = { historyId: common.historyId, slot: common.slot };
        const ns = loadNamespace(packed, 1, context, false);
        for (const [label, input] of [['none', context], ...(side === 'H10' ? [['live',{ ...context, operation: live }],['bounded',{ ...context, operation: bounded }]] : [])]) {
          assert.throws(() => checkAgreement(packed, ns, input), e => {
            console.log(JSON.stringify({ side, kind, label, code:e.code, reason:e.reason, message:e.message }));
            return e.code === 'STORAGE_UNAVAILABLE' && e.reason === 'RECORDS_UNVERIFIABLE';
          });
          if (label!=='none') assert.throws(()=>checkAgreement(packed,ns,{...context,facts:input.operation}),e=>{
            console.log(JSON.stringify({side,kind,label,forgedFullFacts:e.code,reason:e.detail?.reason}));
            return e.code==='READ_UNAVAILABLE' && e.detail?.reason==='FACTS_UNAVAILABLE';
          });
        }
        let g, value;
        try { g = await createGateway(options); value = await g.status('create_incident_ticket'); }
        catch (e) { value = { code: e.code, reason: e.reason, message: e.message }; }
        finally { await g?.close(); }
        console.log(JSON.stringify({ side, kind, recordSha:sha(bytes), value }));
        assert.ok(typeof value.remedy==='string' && value.remedy.includes('Nothing was deleted') && value.remedy.includes('inspect --config'));
        assert.ok(value.code === 'STORAGE_UNAVAILABLE' && value.reason === 'RECORDS_UNVERIFIABLE' ||
          value.reason === 'STORAGE_UNAVAILABLE' && value.storageReason === 'RECORDS_UNVERIFIABLE');
      } finally {
        if (original === null) fs.unlinkSync(dest); else fs.writeFileSync(dest,original);
      }
    }
  }
}
