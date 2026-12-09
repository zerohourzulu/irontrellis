// Strict AT110(g) author control: actual canonical(e) host plus same-process H positive.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { basename, join, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { observeRelayHost } from '../dist/history-read-observation.js';
import { historyReadMark } from '../../core/dist/history-read-observation.js';
import { bindHistoryReadPathForTests, resetHistoryReadsForTests, snapshotHistoryReadsForTests, startHistoryReadCaptureForTests, stopHistoryReadCaptureForTests } from '../../core/test/support/seams-live.mjs';
import { relayStorageFixture, retainRelayOperation } from './support/relay-storage-fixture.mjs';
import { openRelayProducer } from '../../core/test/support/relay-fixture.mjs';
import { readGatewayConfig } from '../dist/config.js';

const OPS = fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url));
const STORE = new URL('../../core/dist/store.js', import.meta.url).href;
const ADAPTER = new URL('../../core/dist/adapter.js', import.meta.url).href;
const HOST = new URL('../dist/history-read-observation.js', import.meta.url).href;
const OPERATIONS = new URL('../dist/operations.js', import.meta.url).href;
const SEAMS = new URL('../../core/test/support/seams-live.mjs', import.meta.url).href;
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
function save(name, value, raw = false) {
  const directory = process.env.IRONTRELLIS_110G_STRICT_EVIDENCE_DIR;
  if (directory === undefined) return;
  fs.mkdirSync(directory, { recursive: true });
  fs.writeFileSync(join(directory, name), raw ? value : JSON.stringify(value, null, 2) + '\n', { flag: 'wx' });
}

test('110g bracket: sync throw, native Promise settlement and thenable identity preserve caller context', async t => {
  const path = '/observer/helper-identity-only';
  bindHistoryReadPathForTests(path, path); startHistoryReadCaptureForTests();
  t.after(() => stopHistoryReadCaptureForTests()); resetHistoryReadsForTests();
  const failure = new Error('same native failure');
  assert.throws(() => observeRelayHost('throw-control', 'control', path, () => { throw failure; }), error => error === failure);
  const pending = Promise.withResolvers();
  const returned = observeRelayHost('promise-control', 'control', path, () => {
    queueMicrotask(() => historyReadMark('read', 'history', path, 'helper/descendant-entry'));
    return pending.promise;
  });
  assert.equal(returned, pending.promise);
  historyReadMark('read', 'history', path, 'helper/outside-caller-entry');
  await Promise.resolve();
  let data = snapshotHistoryReadsForTests(), span = data.spans.find(value => value.name === 'promise-control');
  assert.equal(span.exitSequence, null); assert.notEqual(span.leaveSequence, null);
  assert.equal(span.targetEntryIds.length, 1, 'descendant counted; outside caller is not attributed');
  pending.resolve(23); assert.equal(await returned, 23);
  const rejected = Promise.reject(failure);
  assert.equal(observeRelayHost('reject-control', 'control', path, () => rejected), rejected);
  await assert.rejects(rejected, error => error === failure);
  const thenable = Object.defineProperty({}, 'then', { get() { throw new Error('must not inspect thenable'); } });
  assert.equal(observeRelayHost('thenable-control', 'control', path, () => thenable), thenable);
  data = snapshotHistoryReadsForTests();
  assert.deepEqual(data.spans.map(value => value.outcome), ['threw', 'fulfilled', 'rejected', 'returned']);
  assert.equal(data.pendingSpans, 0); assert.equal(data.pendingEntries, 0); assert.deepEqual(data.errors, []);
  resetHistoryReadsForTests();
});

test('110g bracket: published inert path delegates once without native Promise handlers', () => {
  const code = `import assert from 'node:assert/strict';
const {observeRelayHost}=await import(${JSON.stringify(HOST)});let calls=0;
let speciesReads=0;class ObservedPromise extends Promise{static get [Symbol.species](){speciesReads++;return Promise;}}
const p=ObservedPromise.resolve(9);void Promise.prototype.then.call(p,()=>{},()=>{});
assert.equal(speciesReads,1);const positiveSpeciesReads=speciesReads;speciesReads=0;
Object.defineProperty(Object.prototype,'enterHost',{configurable:true,value:()=>{throw Error('pollution')}});
const result=observeRelayHost('inert','control','/unused',()=>{calls++;return p});
assert.equal(result,p);assert.equal(calls,1);assert.equal(speciesReads,0);
const failure=Error('same');assert.throws(()=>observeRelayHost('inert','control','/unused',()=>{throw failure}),e=>e===failure);
delete Object.prototype.enterHost;
console.log(JSON.stringify({calls,positiveSpeciesReads,helperSpeciesReads:speciesReads,identical:result===p}));`;
  const child = spawnSync(process.execPath, ['--input-type=module', '-e', code], { encoding: 'utf8', timeout: 10_000,
    env: { ...process.env, NODE_OPTIONS: '' } });
  assert.equal(child.error, undefined); assert.equal(child.signal, null); assert.equal(child.status, 0, child.stdout + child.stderr);
  assert.deepEqual(JSON.parse(child.stdout), { calls: 1, positiveSpeciesReads: 1, helperSpeciesReads: 0, identical: true });
});

function preload({ aliases, observationFile }) {
  return String.raw`
import fs from 'node:fs';
import crypto from 'node:crypto';
import { createRequire, syncBuiltinESMExports } from 'node:module';
import { fileURLToPath } from 'node:url';
import * as store from ${JSON.stringify(STORE)};
import * as adapter from ${JSON.stringify(ADAPTER)};
import { observeRelayHost } from ${JSON.stringify(HOST)};
import { bindHistoryReadPathForTests, resetHistoryReadsForTests, snapshotHistoryReadsForTests, startHistoryReadCaptureForTests, stopHistoryReadCaptureForTests, SEAMS_LIVE } from ${JSON.stringify(SEAMS)};
const aliases=${JSON.stringify(aliases)}, probe=store.openHistoryStore(aliases[0],{witness:false});
const canonical=probe.path, beforeCapture=snapshotHistoryReadsForTests();
if(beforeCapture.captureEnabled||beforeCapture.counter!==0||beforeCapture.entries.length||beforeCapture.spans.length||beforeCapture.errors.length)
 throw Error('default-off capture retained unused events');
for(const alias of [...aliases,canonical])bindHistoryReadPathForTests(alias,canonical);
startHistoryReadCaptureForTests();resetHistoryReadsForTests();
const coreResolution=createRequire(${JSON.stringify(OPERATIONS)}).resolve('@ramex-labs/irontrellis/adapter');
if(coreResolution!==fileURLToPath(${JSON.stringify(ADAPTER)})||store.openRelayOperator!==adapter.openRelayOperator||!SEAMS_LIVE)
 throw Error('strict control must use actual production Core module graph');
const descriptor=Object.getOwnPropertyDescriptor(crypto,'sign'), originalWrite=fs.writeFileSync;
let signs=0;
Object.defineProperty(crypto,'sign',{...descriptor,value:function(...args){signs++;return Reflect.apply(descriptor.value,this,args)}});
syncBuiltinESMExports();
process.on('exit',()=>{
 const errors=[];let positiveRows=null;
 try{
  observeRelayHost('target-history-positive','same-process-control',canonical,()=>{
   const known=store.openHistoryStore(canonical,{witness:false});
   try{positiveRows=known.readAll().length;return true;}finally{known.close();}
  });
 }catch(error){errors.push({phase:'positive',message:String(error?.message??error)});}
 try{probe.close();}catch(error){errors.push({phase:'probe-close',message:String(error?.message??error)});}
 try{Object.defineProperty(crypto,'sign',descriptor);syncBuiltinESMExports();}catch(error){errors.push({phase:'restore',message:String(error?.message??error)});}
 const current=Object.getOwnPropertyDescriptor(crypto,'sign'), observation=snapshotHistoryReadsForTests();
 try{stopHistoryReadCaptureForTests();}catch(error){errors.push({phase:'capture-stop',message:String(error?.message??error)});}
 const captureStopped=snapshotHistoryReadsForTests().captureEnabled===false;
 const data={canonicalHistoryPath:canonical,aliases,coreResolution,storeModule:${JSON.stringify(STORE)},nativeSignCalls:signs,
  nativeSignerDescriptorRestored:current?.value===descriptor.value&&current?.writable===descriptor.writable&&current?.configurable===descriptor.configurable&&current?.enumerable===descriptor.enumerable,
  positiveRows,controlErrors:errors,beforeCapture,observation,captureStopped,
  authoritative:true,phase:'final-after-CLI-and-positive-control',
  livePromiseObserverEffect:'native rejection observation changes test-live handled bookkeeping; published inert attaches no handlers',
  pendingLimit:'observed pending entries/spans and retained late events; arbitrary unref/external future callbacks are not claimed drained'};
 try{originalWrite(${JSON.stringify(observationFile)},JSON.stringify(data,null,2)+'\n',{flag:'wx'});}catch{/* missing evidence fails test */}
});
`;
}

test('AT110(g) strict native author control: canonical(e) actual hosts zero and same-process known-H positive', { timeout: 30_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'strict-counter' }), operator = await f.installOperator();
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'strict-counter' });
  const label = 'strict-counter', operation = retainRelayOperation(f, label), config = readGatewayConfig(f.configFile);
  const ticket = config.operations.find(job => job.name === 'create_incident_ticket'); assert.ok(ticket);
  fs.writeFileSync(f.configFile, JSON.stringify({ ...config, operations: [{ ...ticket, businessKey: `relay-fixture:${label}` }] }) + '\n', { mode: 0o600 });
  const now = Math.max(Date.now(), f.state().head.canonicalTime); f.local.now = () => now;
  const producer = await openRelayProducer({ owner: f.owner, local: f.local, connectorSigner: f.connectorSigner, storageBinding: f.binding() });
  try { await producer.seedAnchored(operation, { target: `anchor:${f.manifest.chain.id}`, expiresAt: now + 60_000 }); }
  finally { await producer.close(); }
  const beforeState = f.state(), before = f.historyBytes(), paths = f.paths(operation.intentId);
  assert.equal(beforeState.relays.get(operation.intentId).status, 'ANCHORED');
  assert.equal(fs.existsSync(paths.attempt), false); assert.equal(f.countCalls(), 0);
  const anchor = fs.readdirSync(dirname(f.local.historyFile)).filter(name => name.startsWith(basename(f.local.historyFile) + '.attempt-storage-'));
  assert.equal(anchor.length, 1);
  const sidePaths = { marker: join(f.config.storage, 'irontrellis-storage-generation.json'),
    anchor: join(dirname(f.local.historyFile), anchor[0]), request: f.requestPath(operation.intentId) };
  const sideBytes = Object.fromEntries(Object.entries(sidePaths).map(([name, path]) => [name, fs.readFileSync(path)]));
  save('history-before.jsonl', before, true);
  for (const [name, bytes] of Object.entries(sideBytes)) save(`side-${name}-before.json`, bytes, true);
  const observerFile = join(f.directory, 'strict-final.json'), preloadFile = join(f.directory, 'strict-preload.mjs');
  fs.writeFileSync(preloadFile, preload({ aliases: [f.local.historyFile, config.historyFile], observationFile: observerFile }), { flag: 'wx', mode: 0o600 });
  save('strict-preload.mjs', fs.readFileSync(preloadFile), true);
  const argv = ['--import', pathToFileURL(preloadFile).href, OPS, 'relay-cancel', '--config', f.configFile, '--operation', operation.intentId,
    '--command-id', 'strict:cancel', '--operator-session', operator.session, '--operator-key', operator.keyFile, '--reason', 'ops:strict-counter'];
  const child = spawnSync(process.execPath, argv, { encoding: 'utf8', timeout: 20_000 });
  save('cli-stdout.log', child.stdout ?? '', true); save('cli-stderr.log', child.stderr ?? '', true);
  save('cli-result.json', { argv: [process.execPath, ...argv], status: child.status, signal: child.signal,
    error: child.error === undefined ? null : { code: child.error.code ?? null, message: child.error.message } });
  if (fs.existsSync(observerFile)) save('strict-control-final.json', fs.readFileSync(observerFile), true);
  const after = f.historyBytes(), afterState = f.state(); save('history-after.jsonl', after, true);
  const proof = { before: { sha256: hash(before), bytes: before.length, head: beforeState.head },
    after: { sha256: hash(after), bytes: after.length, head: afterState.head }, prefixUnchanged: after.subarray(0, before.length).equals(before), sideFiles: {} };
  for (const [name, path] of Object.entries(sidePaths)) {
    const bytes = fs.readFileSync(path); save(`side-${name}-after.json`, bytes, true);
    proof.sideFiles[name] = { before: hash(sideBytes[name]), after: hash(bytes), unchanged: bytes.equals(sideBytes[name]) };
  }
  save('history-proof.json', proof);
  assert.equal(child.error, undefined, String(child.error)); assert.equal(child.signal, null); assert.equal(child.status, 0, child.stdout + child.stderr);
  const answer = JSON.parse(child.stdout); assert.equal(answer.status, 'RECORDED'); assert.equal(answer.written, true);
  const added = afterState.events.slice(beforeState.events.length); assert.equal(added.length, 1);
  assert.equal(added[0].type, 'RELAY_COMPENSATION_RECORDED'); assert.equal(added[0].data.kind, 'CANCELLED'); assert.equal(added[0].id, answer.eventId);
  assert.equal(proof.prefixUnchanged, true); for (const value of Object.values(proof.sideFiles)) assert.equal(value.unchanged, true);
  assert.equal(fs.existsSync(paths.attempt), false); assert.equal(f.countCalls(), 0);
  const final = JSON.parse(fs.readFileSync(observerFile, 'utf8')), data = final.observation;
  assert.equal(final.canonicalHistoryPath, fs.realpathSync(f.local.historyFile));
  assert.equal(final.authoritative, true); assert.equal(final.phase, 'final-after-CLI-and-positive-control');
  assert.equal(final.nativeSignCalls, 1); assert.equal(final.nativeSignerDescriptorRestored, true); assert.deepEqual(final.controlErrors, []);
  assert.equal(data.captureEnabled, true); assert.equal(final.captureStopped, true);
  assert.equal(final.beforeCapture.captureEnabled, false); assert.equal(final.beforeCapture.counter, 0);
  for (const key of ['entries', 'spans', 'errors']) assert.deepEqual(final.beforeCapture[key], []);
  assert.deepEqual(data.errors, []); assert.equal(data.unknownAttributions, 0); assert.equal(data.pendingEntries, 0); assert.equal(data.pendingSpans, 0);
  const outer = data.spans.filter(span => span.name === 'relayHostCheck'), inner = data.spans.filter(span => span.name === 'relayDispatchNotStarted');
  assert.equal(outer.length, 1); assert.equal(inner.length, 1);
  for (const span of [...outer, ...inner]) {
    assert.equal(span.intentId, operation.intentId); assert.equal(span.canonicalHistoryPath, final.canonicalHistoryPath);
    assert.deepEqual(span.targetEntryIds, []); assert.deepEqual(span.afterExitTargetEntryIds, []);
    assert.notEqual(span.leaveSequence, null); assert.notEqual(span.exitSequence, null); assert.equal(span.outcome, 'returned');
  }
  assert.equal(inner[0].parentId, outer[0].id);
  assert.ok(outer[0].enterSequence < inner[0].enterSequence && inner[0].exitSequence < outer[0].exitSequence);
  const positive = data.spans.filter(span => span.name === 'target-history-positive'); assert.equal(positive.length, 1);
  assert.ok(positive[0].targetEntryIds.length >= 1); assert.ok(final.positiveRows > 0);
  assert.ok(data.entries.some(entry => positive[0].targetEntryIds.includes(entry.id) && entry.kind === 'read'
    && entry.role === 'history' && entry.canonicalHistoryPath === final.canonicalHistoryPath && entry.entry === 'store/readHistoryBytes/entry'));
  t.diagnostic(JSON.stringify({ recorded: true, nativeSignCalls: final.nativeSignCalls, hostTargetReads: [0, 0],
    positiveTargetEntries: positive[0].targetEntryIds.length, sameCanonicalPath: final.canonicalHistoryPath }));
});
