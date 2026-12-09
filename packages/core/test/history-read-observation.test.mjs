// Counter controls only; actual production host qualification belongs to the Gateway file.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, symlinkSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { spawnSyncBounded } from './support/bounded-child.mjs'; // MR-475 addendum: bounded, the hang named
import { join } from 'node:path';
import { createRelayFixture } from './support/relay-fixture.mjs';
import { HISTORY_READS, STORE_COUNTERS, storeCounters, resetStoreCountersForTests, bindHistoryReadPathForTests,
  startHistoryReadCaptureForTests, stopHistoryReadCaptureForTests, resetHistoryReadsForTests, snapshotHistoryReadsForTests } from './support/seams-live.mjs';
import { historyReadEntry } from '../dist/history-read-observation.js';
import { openHistoryStore, readGenesisLine } from '../dist/store.js';
import { readSnapshotBase, readJournal, readSnapshotFiles, recordsAt, journalRecordHash } from '../dist/snapshot.js';
const WIN_SKIP_SYMLINK = process.platform === "win32" && "creates a symbolic link; on Windows that needs administrator rights or developer mode";

function bracket(name, path, work) {
  const token = HISTORY_READS.enterHost(name, 'control', path);
  let value;
  try { value = work(); }
  catch (error) { HISTORY_READS.leaveHostContext(token); HISTORY_READS.settleHost(token, 'threw'); throw error; }
  HISTORY_READS.leaveHostContext(token);
  HISTORY_READS.settleHost(token, 'returned');
  return value;
}
async function fixture(t) {
  assert.equal(snapshotHistoryReadsForTests().captureEnabled, false);
  const f = await createRelayFixture(t), initial = openHistoryStore(f.local.historyFile, { witness: false });
  const path = initial.path; initial.close();
  bindHistoryReadPathForTests(f.local.historyFile, path);
  bindHistoryReadPathForTests(path, path);
  startHistoryReadCaptureForTests();
  const probe = openHistoryStore(path, { witness: false });
  resetHistoryReadsForTests();
  t.after(() => { try { probe.close(); } finally { if (snapshotHistoryReadsForTests().captureEnabled) stopHistoryReadCaptureForTests(); } });
  return { f, probe, path };
}
const metadata = path => ({ kind: 'read', role: 'history', historyPath: path, path, entry: 'control/native-read', async: false });

const diagnosticCounterNames = ['fullReplays', 'resumes', 'snapshotRebuilds', 'rootRecomputations', 'poolPrefixHashes', 'poolPrefixBytes', 'poolReloads',
  'packedItemIndexBuilds', 'packedItemIndexEvents'];

test('110g counter: default-off retains the exact nine union diagnostics and no detailed observations or promise handlers', async t => {
  assert.deepEqual(Object.keys(storeCounters), diagnosticCounterNames);
  assert.deepEqual(Reflect.ownKeys(HISTORY_READS), []);
  const f = await createRelayFixture(t), probe = openHistoryStore(f.local.historyFile, { witness: false }), path = probe.path;
  probe.close();
  const filesAcquiredOff = readSnapshotFiles(path); assert.ok(filesAcquiredOff);
  const before = structuredClone(storeCounters); assert.ok(readGenesisLine(path)); assert.deepEqual(storeCounters, before);
  resetHistoryReadsForTests();
  assert.equal(snapshotHistoryReadsForTests().captureEnabled, false); assert.deepEqual(Reflect.ownKeys(HISTORY_READS), []);
  let speciesReads = 0;
  class ObservedPromise extends Promise { static get [Symbol.species]() { speciesReads++; return Promise; } }
  const promise = ObservedPromise.resolve(11); void Promise.prototype.then.call(promise, () => {}, () => {});
  assert.equal(speciesReads, 1); speciesReads = 0;
  assert.equal(historyReadEntry(metadata(path), () => promise), promise); assert.equal(speciesReads, 0);
  let data = snapshotHistoryReadsForTests();
  assert.equal(data.captureEnabled, false); assert.equal(data.counter, 0);
  assert.deepEqual(data.entries, []); assert.deepEqual(data.spans, []); assert.deepEqual(data.errors, []); assert.equal(data.unknownAttributions, 0);
  bindHistoryReadPathForTests(f.local.historyFile, path); bindHistoryReadPathForTests(path, path);
  startHistoryReadCaptureForTests();
  t.after(() => { if (snapshotHistoryReadsForTests().captureEnabled) stopHistoryReadCaptureForTests(); });
  bracket('owner-not-guessed', path, () => recordsAt(filesAcquiredOff, filesAcquiredOff.base.position));
  data = snapshotHistoryReadsForTests();
  assert.equal(data.unknownAttributions, 1, 'cache acquired while disabled has no invented provenance');
  resetHistoryReadsForTests(); stopHistoryReadCaptureForTests();
  assert.equal(snapshotHistoryReadsForTests().captureEnabled, false); assert.deepEqual(Reflect.ownKeys(HISTORY_READS), []);
});

test('110g counter: explicit capture, legacy reset independence, pending guards and stale descendants preserve lifecycle', async t => {
  const { path } = await fixture(t);
  assert.equal(snapshotHistoryReadsForTests().captureEnabled, true);
  assert.deepEqual(Object.keys(HISTORY_READS).sort(), ['beginEntry', 'settleEntry', 'enterHost', 'leaveHostContext', 'settleHost'].sort());
  const beforeRepeatedStart = snapshotHistoryReadsForTests();
  assert.throws(() => startHistoryReadCaptureForTests(), /already enabled/);
  assert.deepEqual(snapshotHistoryReadsForTests(), beforeRepeatedStart);
  bracket('positive/activation', path, () => assert.ok(readGenesisLine(path)));
  assert.ok(snapshotHistoryReadsForTests().spans[0].targetEntryIds.length > 0);
  resetHistoryReadsForTests();
  const token = HISTORY_READS.enterHost('pending/lifecycle', 'control', path), pending = Promise.withResolvers();
  const original = historyReadEntry({ ...metadata(path), async: true }, () => pending.promise);
  const retained = snapshotHistoryReadsForTests();
  STORE_COUNTERS.count('fullReplays', 3); resetStoreCountersForTests();
  assert.deepEqual(Object.keys(storeCounters), diagnosticCounterNames);
  assert.deepEqual(Object.values(storeCounters), diagnosticCounterNames.map(() => 0));
  assert.deepEqual(snapshotHistoryReadsForTests(), retained, 'legacy reset cannot clear active detailed count or ledger');
  for (const control of [stopHistoryReadCaptureForTests, resetHistoryReadsForTests]) assert.throws(control, /still active/);
  assert.deepEqual(snapshotHistoryReadsForTests(), retained, 'rejected toggles cannot mutate an active ledger');
  HISTORY_READS.leaveHostContext(token);
  const leftPending = snapshotHistoryReadsForTests();
  for (const control of [stopHistoryReadCaptureForTests, resetHistoryReadsForTests]) assert.throws(control, /still active/);
  assert.deepEqual(snapshotHistoryReadsForTests(), leftPending, 'rejected pending-work toggles cannot mutate the ledger');
  pending.resolve(31); assert.equal(await original, 31); HISTORY_READS.settleHost(token, 'fulfilled');
  const complete = snapshotHistoryReadsForTests(); stopHistoryReadCaptureForTests();
  assert.deepEqual(snapshotHistoryReadsForTests(), { ...complete, captureEnabled: false });
  assert.deepEqual(Reflect.ownKeys(HISTORY_READS), []);
  assert.ok(readGenesisLine(path)); assert.deepEqual(snapshotHistoryReadsForTests(), { ...complete, captureEnabled: false });
  resetHistoryReadsForTests(); assert.equal(snapshotHistoryReadsForTests().captureEnabled, false); assert.equal(snapshotHistoryReadsForTests().counter, 0);
  startHistoryReadCaptureForTests();
  const release = Promise.withResolvers(), late = Promise.withResolvers();
  bracket('old-generation', path, () => {
    queueMicrotask(async () => { await release.promise; readGenesisLine(path); late.resolve(); });
    return true;
  });
  stopHistoryReadCaptureForTests(); resetHistoryReadsForTests(); startHistoryReadCaptureForTests();
  release.resolve(); await late.promise;
  const stale = snapshotHistoryReadsForTests();
  assert.ok(stale.unknownAttributions > 0); assert.ok(stale.errors.some(error => error.kind === 'stale-context'));
  resetHistoryReadsForTests(); stopHistoryReadCaptureForTests();
});

test('110g counter: same canonical H genesis/open/private cache and persistent cache routes are positive', async t => {
  const { path, probe } = await fixture(t);
  bracket('positive/actual-store', path, () => {
    assert.ok(readGenesisLine(path));
    const second = openHistoryStore(path, { witness: false });
    try { assert.ok(second.state().events.length > 0); second.head(); second.readAll(); second.verify(); }
    finally { second.close(); }
    probe.state(); probe.head(); probe.readAll(); probe.loadedBy(); void probe.format;
    const base = readSnapshotBase(path);
    assert.ok(base, 'the real fixture has a persistent snapshot base; no skipped cache control');
    readJournal(path, base); assert.ok(readSnapshotFiles(path));
  });
  const observed = snapshotHistoryReadsForTests(), span = observed.spans[0];
  assert.ok(span.targetEntryIds.length >= 1);
  for (const entry of observed.entries) assert.equal(entry.canonicalHistoryPath, path);
  for (const role of ['history', 'state', 'journal', 'store-cache'])
    assert.ok(observed.entries.some(entry => entry.role === role), `positive ${role} acquisition`);
  for (const route of ['store/readGenesisLine/entry', 'store/#current/entry', 'store/#verify/entry', 'store/#syncFile/entry'])
    assert.ok(observed.entries.some(entry => entry.entry === route), `positive ${route}`);
  assert.deepEqual(observed.errors, []); assert.equal(observed.unknownAttributions, 0);
  assert.equal(observed.pendingEntries, 0); assert.equal(observed.pendingSpans, 0);
});

test('110g counter: persisted snapshot views retain owner provenance across the host boundary', async t => {
  const { path } = await fixture(t), files = readSnapshotFiles(path);
  assert.ok(files, 'acquire real persisted cache outside the observed host');
  assert.deepEqual(Object.keys(files).sort(), ['base', 'journal'], 'provenance never changes SnapshotFiles shape');
  resetHistoryReadsForTests();
  bracket('positive/acquired-cache-view', path, () => {
    assert.ok(recordsAt(files, files.base.position));
    journalRecordHash(files, files.journal[0]?.position ?? files.base.position);
  });
  let data = snapshotHistoryReadsForTests();
  assert.equal(data.spans[0].targetEntryIds.length, 2);
  assert.deepEqual(data.entries.map(entry => entry.entry), ['snapshot/recordsAt/entry', 'snapshot/journalRecordHash/entry']);
  for (const entry of data.entries) {
    assert.equal(entry.kind, 'cache'); assert.equal(entry.role, 'store-cache'); assert.equal(entry.canonicalHistoryPath, path);
  }
  assert.deepEqual(data.errors, []); assert.equal(data.pendingEntries, 0);
  resetHistoryReadsForTests();
  bracket('negative/ownerless-snapshot', path, () => recordsAt({ ...files }, files.base.position));
  data = snapshotHistoryReadsForTests();
  assert.deepEqual(data.spans[0].targetEntryIds, []);
  assert.equal(data.unknownAttributions, 1, 'missing provenance prevents a green target zero');
  assert.equal(data.entries[0].canonicalHistoryPath, null);
  assert.equal(Object.hasOwn(data.entries[0], 'historyPath'), false, 'do not invent a history owner');
  assert.ok(data.errors.length > 0); resetHistoryReadsForTests();
});

test('110g counter: a real symlink alias enters the same canonical target history', { skip: WIN_SKIP_SYMLINK }, async t => {
  const { path, f } = await fixture(t), alias = join(f.directory, 'target-history-alias.jsonl');
  symlinkSync(path, alias);
  bindHistoryReadPathForTests(alias, path); resetHistoryReadsForTests();
  bracket('positive/real-history-alias', path, () => {
    const reader = openHistoryStore(alias, { witness: false });
    try { assert.equal(reader.path, path); assert.ok(reader.readAll().length > 0); }
    finally { reader.close(); }
  });
  const data = snapshotHistoryReadsForTests(), span = data.spans[0];
  assert.ok(span.targetEntryIds.length > 0);
  assert.ok(data.entries.some(entry => span.targetEntryIds.includes(entry.id) && entry.historyPath === alias
    && entry.canonicalHistoryPath === path && entry.kind === 'open' && entry.role === 'history'));
  assert.ok(data.entries.some(entry => entry.canonicalHistoryPath === path && entry.kind === 'read' && entry.role === 'history'));
  assert.deepEqual(data.errors, []); assert.equal(data.unknownAttributions, 0);
});

test('110g counter: one global native-read event belongs to both nested spans; other H stays separate', async t => {
  const { path, f } = await fixture(t);
  const other = join(f.directory, 'other-history.jsonl');
  writeFileSync(other, readFileSync(path), { flag: 'wx', mode: 0o600 });
  bindHistoryReadPathForTests(other, other);
  resetHistoryReadsForTests();
  bracket('outer', path, () => bracket('inner', path, () => historyReadEntry(metadata(path), () => readFileSync(path))));
  let observed = snapshotHistoryReadsForTests();
  assert.equal(observed.counter, 1); assert.equal(observed.entries.length, 1);
  assert.deepEqual(observed.spans.map(span => span.targetEntryIds), [[1], [1]]);
  assert.equal(observed.spans[1].parentId, observed.spans[0].id);
  assert.ok(observed.spans[1].exitSequence < observed.spans[0].exitSequence);
  resetHistoryReadsForTests();
  bracket('target-only', path, () => historyReadEntry(metadata(other), () => readFileSync(other)));
  observed = snapshotHistoryReadsForTests();
  assert.deepEqual(observed.spans[0].targetEntryIds, []);
  assert.equal(observed.spans[0].otherHistoryEntryIds.length, 1);
  assert.equal(observed.entries[0].canonicalHistoryPath, other);
  assert.deepEqual(observed.errors, []);
});

test('110g counter: a read scheduled after synchronous return retains its returned host lineage', async t => {
  const { path } = await fixture(t), done = Promise.withResolvers();
  bracket('scheduled/known-H', path, () => {
    queueMicrotask(() => { try { readGenesisLine(path); done.resolve(); } catch (error) { done.reject(error); } });
    return true;
  });
  assert.equal(snapshotHistoryReadsForTests().spans[0].targetEntryIds.length, 0);
  await done.promise;
  const observed = snapshotHistoryReadsForTests();
  assert.ok(observed.spans[0].afterExitTargetEntryIds.length >= 1);
  assert.equal(observed.entries[0].canonicalHistoryPath, path);
  assert.deepEqual(observed.errors, []);
});

test('110g counter: native promises count synchronously and retain identity, pending and exact errors', async t => {
  const { path } = await fixture(t), pending = Promise.withResolvers();
  const token = HISTORY_READS.enterHost('promise/known-H', 'control', path);
  const result = historyReadEntry({ ...metadata(path), async: true }, () => pending.promise);
  assert.equal(result, pending.promise);
  assert.equal(snapshotHistoryReadsForTests().counter, 1, 'entry counted before promise escapes');
  assert.equal(snapshotHistoryReadsForTests().pendingEntries, 1);
  HISTORY_READS.leaveHostContext(token);
  // Caller work is outside the pending host context, even when it reads the same H.
  historyReadEntry(metadata(path), () => readFileSync(path));
  pending.resolve(17); assert.equal(await result, 17);
  HISTORY_READS.settleHost(token, 'fulfilled');
  let observed = snapshotHistoryReadsForTests();
  assert.deepEqual(observed.spans[0].targetEntryIds, [1]);
  assert.equal(observed.pendingEntries, 0); assert.equal(observed.pendingSpans, 0);
  const failure = new Error('native control rejection'), rejected = Promise.reject(failure);
  const original = historyReadEntry({ ...metadata(path), async: true }, () => rejected);
  assert.equal(original, rejected); await assert.rejects(original, error => error === failure);
  const thrown = new Error('native synchronous control error');
  assert.throws(() => historyReadEntry(metadata(path), () => { throw thrown; }), error => error === thrown);
  observed = snapshotHistoryReadsForTests();
  assert.ok(observed.entries.some(entry => entry.outcome === 'rejected'));
  assert.ok(observed.entries.some(entry => entry.outcome === 'threw'));
  assert.deepEqual(observed.errors, []);
});

test('110g counter: unknown alias attribution cannot become a green zero and hooks never throw', async t => {
  const { path } = await fixture(t);
  let token;
  assert.doesNotThrow(() => { token = HISTORY_READS.beginEntry({ ...metadata(path), historyPath: path + '.unknown-alias' }); });
  let observed = snapshotHistoryReadsForTests();
  assert.equal(observed.unknownAttributions, 1); assert.equal(observed.entries[0].canonicalHistoryPath, null);
  // Deliberately incomplete entry is retained, not treated as quiescent zero.
  assert.equal(observed.pendingEntries, 1);
  assert.throws(() => resetHistoryReadsForTests(), /still active/);
  HISTORY_READS.settleEntry(token, 'threw');
  // Malformed hooks remain guarded and produce an error rather than replacing product behavior.
  assert.doesNotThrow(() => HISTORY_READS.settleHost(undefined, 'returned'));
  observed = snapshotHistoryReadsForTests(); assert.ok(observed.errors.length >= 2);
  assert.equal(observed.pendingEntries, 0);
  resetHistoryReadsForTests();
});

test('110g counter: the published inert helper preserves value, throw and Promise without observers', () => {
  const helper = new URL('../dist/history-read-observation.js', import.meta.url).href;
  const inert = new URL('../dist/seams-inert.js', import.meta.url).href;
  const code = `import assert from 'node:assert/strict';
const {historyReadEntry}=await import(${JSON.stringify(helper)});
const {HISTORY_READS}=await import(${JSON.stringify(inert)});
assert.equal(Object.getPrototypeOf(HISTORY_READS),null);assert.ok(Object.isFrozen(HISTORY_READS));assert.deepEqual(Reflect.ownKeys(HISTORY_READS),[]);
const meta={kind:'read',role:'history',historyPath:'/unused',entry:'inert',async:false};let n=0;
Object.defineProperty(Object.prototype,'beginEntry',{configurable:true,value:()=>{throw Error('poison')}});
assert.equal(historyReadEntry(meta,()=>{n++;return false}),false);assert.equal(n,1);
const failure=Error('same');assert.throws(()=>historyReadEntry(meta,()=>{throw failure}),e=>e===failure);
let speciesReads=0;class ObservedPromise extends Promise{static get [Symbol.species](){speciesReads++;return Promise;}}
const p=ObservedPromise.resolve(1);void Promise.prototype.then.call(p,()=>{},()=>{});
assert.equal(speciesReads,1);const positiveSpeciesReads=speciesReads;speciesReads=0;let promiseDelegations=0;
assert.equal(historyReadEntry(meta,()=>{promiseDelegations++;return p}),p);assert.equal(speciesReads,0);assert.equal(promiseDelegations,1);
delete Object.prototype.beginEntry;
console.log(JSON.stringify({delegated:n,positiveSpeciesReads,helperSpeciesReads:speciesReads,promiseDelegations,inert:true}));`;
  const child = spawnSyncBounded(process.execPath, ['--input-type=module', '-e', code], {
    encoding: 'utf8', timeout: 10_000, env: { ...process.env, NODE_OPTIONS: '' },
  });
  assert.equal(child.error, undefined); assert.equal(child.signal, null); assert.equal(child.status, 0, child.stdout + child.stderr);
  assert.deepEqual(JSON.parse(child.stdout), { delegated: 1, positiveSpeciesReads: 1, helperSpeciesReads: 0, promiseDelegations: 1, inert: true });
});
