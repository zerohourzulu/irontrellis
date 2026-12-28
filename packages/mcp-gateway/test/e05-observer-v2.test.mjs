// Observer UNIT controls only: the bridge below is labelled test scaffolding.
// It is not a Core owner/LOCKED/QUERY attribution or a product E05 fixture.
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { installLogicalNodeReadObserver } from './support/logical-node-read-observer-v2.mjs';
const WIN_SKIP_SYMLINK = process.platform === "win32" && "creates a symbolic link; on Windows that needs administrator rights or developer mode";
const WIN_SKIP_MODES = process.platform === "win32" && "asserts POSIX mode bits; on Windows the ACL decides access (docs/PLATFORMS.md section 3)";

const SUFFIXES = ['attempt.json', 'report.json', 'stopping.json', 'recovery-permit.json', 'recovery-used.json'];
const NATIVE_NAMES = ['openSync', 'readFileSync', 'readSync', 'closeSync', 'statSync', 'fstatSync', 'lstatSync', 'realpathSync'];
const CALLBACK_NAMES = ['beginEntry', 'settleEntry', 'enterHost', 'leaveHostContext', 'settleHost'];
const READ_FLAGS = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0);
const hash = value => createHash('sha256').update(value).digest('hex');
let fixtureSequence = 0;

function descriptorsOf(object, names) {
  return Object.fromEntries(names.map(name => [name, Object.getOwnPropertyDescriptor(object, name)]));
}
function assertDescriptors(object, saved) {
  for (const [name, descriptor] of Object.entries(saved)) assert.deepEqual(Object.getOwnPropertyDescriptor(object, name), descriptor, name);
}
function nativeOpen(path, flags = READ_FLAGS) {
  try { return { outcome: 'returned', value: fs.openSync(path, flags) }; }
  catch (error) { return { outcome: 'threw', error }; }
}
function requireENOENT(path) {
  const result = nativeOpen(path);
  if (result.outcome === 'returned') {
    fs.closeSync(result.value);
    assert.fail('native open unexpectedly returned for an absent path');
  }
  assert.equal(result.error.code, 'ENOENT');
  return result.error;
}
function unitControlPartition(snapshot) {
  const labelled = snapshot.spans.filter(span => span.name === 'observer-unit-control');
  assert.equal(labelled.length, 1, 'one actual labelled unit-control span');
  const span = labelled[0], byId = new Map(snapshot.events.map(event => [event.id, event]));
  assert.equal(byId.size, snapshot.events.length, 'event IDs remain unique');
  const entries = span.entryIds.map(id => {
    const event = byId.get(id);
    assert.notEqual(event, undefined, 'span entry refers to a retained native event');
    assert.deepEqual(event.spanIds, [span.id], 'entry belongs to the actual labelled control');
    return event;
  });
  const unscopedPreparationEvents = snapshot.events.filter(event => event.spanIds.length === 0);
  assert.equal(entries.length + unscopedPreparationEvents.length, snapshot.events.length, 'all events remain represented');
  return { span, entries, unscopedPreparationEvents };
}
function unitFixture(t) {
  const root = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), 'e05-observer-v2-unit-')));
  fs.chmodSync(root, 0o700);
  const storage = join(root, 'g1-storage'); fs.mkdirSync(storage, { mode: 0o700 });
  const historyFile = join(root, 'history.jsonl'), history = Buffer.from('observer-unit-target-history\n');
  fs.writeFileSync(historyFile, history, { mode: 0o600 });
  const stem = 'ab'.repeat(32), absentMemberPaths = SUFFIXES.map(suffix => join(storage, `${stem}.${suffix}`));
  const bridge = {
    beginEntry() { return Object.freeze({ label: 'observer-unit-entry' }); },
    settleEntry() {},
    enterHost() { return Object.freeze({ label: 'observer-unit-span' }); },
    leaveHostContext() {},
    settleHost() {},
  };
  const nativeDescriptors = descriptorsOf(fs, NATIVE_NAMES), bridgeDescriptors = descriptorsOf(bridge, CALLBACK_NAMES);
  let observer = null, proof = null, closed = false;
  const id = ++fixtureSequence;
  function install(options = {}) {
    observer = installLogicalNodeReadObserver({ historyFile, absentMemberPaths, ...options });
    return observer;
  }
  function start() {
    observer.bindCanonicalHistory(historyFile);
    observer.attachHostBridge(bridge);
    observer.startCapture();
  }
  function enter(name = 'observer-unit-control') { return bridge.enterHost(name, `unit:${stem}`, historyFile); }
  function leave(token) { bridge.leaveHostContext(token); }
  function settle(token, outcome = 'returned') { bridge.settleHost(token, outcome); }
  function span(work) {
    const token = enter(); let outcome = 'returned';
    try { return work(); } catch (error) { outcome = 'threw'; throw error; }
    finally { leave(token); settle(token, outcome); }
  }
  function finish(label, details = {}) {
    const snapshot = observer.snapshot();
    proof = { label, scope: 'observer-unit-only; no product Core owner or phase claim', ...details, snapshot, restoration: null };
    observer.stopCapture(); observer.detachHostBridge();
    const restoration = observer.restoreNative();
    proof.restoration = restoration;
    assert.equal(restoration.descriptorsRestored, true); assert.deepEqual(restoration.errors, []);
    assertDescriptors(fs, nativeDescriptors); assertDescriptors(bridge, bridgeDescriptors);
    assert.equal(snapshot.pendingSpans, 0); assert.equal(snapshot.pendingEntries, 0); assert.equal(snapshot.droppedEvents, 0);
    t.diagnostic(JSON.stringify(proof));
    return snapshot;
  }
  t.after(() => {
    if (closed) return;
    closed = true;
    // Artifacts are optional. Default execution needs no private environment or
    // retained files; the temporary unit fixture is always cleaned up.
    try {
      const restoration = observer?.restoreNative() ?? null;
      assertDescriptors(fs, nativeDescriptors); assertDescriptors(bridge, bridgeDescriptors);
      if (restoration !== null) { assert.equal(restoration.descriptorsRestored, true); assert.deepEqual(restoration.errors, []); }
      if (process.env.E05_OBSERVER_UNIT_ARTIFACT_DIR !== undefined) {
        fs.mkdirSync(process.env.E05_OBSERVER_UNIT_ARTIFACT_DIR, { recursive: true });
        fs.writeFileSync(join(process.env.E05_OBSERVER_UNIT_ARTIFACT_DIR, `observer-unit-${id}.json`),
          JSON.stringify(proof ?? { scope: 'observer-unit-only', incomplete: true, restoration }, null, 2) + '\n', { flag: 'wx' });
      }
    } finally { fs.rmSync(root, { recursive: true, force: true }); }
  });
  return { root, storage, stem, historyFile, history, absentMemberPaths, bridge, install, start, enter, leave, settle, span, finish };
}

test('E05 observer unit: exact five absent G1 members retain genuine ENOENT in unsettled nested spans', { skip: WIN_SKIP_MODES, concurrency: false }, t => {
  const f = unitFixture(t), observer = f.install();
  for (const path of f.absentMemberPaths) requireENOENT(path);
  assert.equal(observer.snapshot().events.length, 0, 'default-off native outcome does not start capture');
  f.start();
  const outer = f.enter('observer-unit-outer'), inner = f.enter('observer-unit-inner');
  const nativeCodes = [];
  try { for (const path of f.absentMemberPaths) nativeCodes.push(requireENOENT(path).code); }
  finally { f.leave(inner); f.settle(inner); f.leave(outer); f.settle(outer); }
  const s = f.finish('registered-five-native-ENOENT', { nativeCodes });
  assert.deepEqual(nativeCodes, Array(5).fill('ENOENT'));
  assert.equal(s.absentMemberRegistration.length, 5);
  assert.equal(s.events.length, 5); assert.equal(s.unknownAttributions, 0); assert.deepEqual(s.errors, []);
  assert.equal(s.targetOpenEntries, 0); assert.equal(s.targetReadEntries, 0);
  assert.deepEqual(s.events.map(e => e.resolvedPath), f.absentMemberPaths);
  for (const event of s.events) {
    assert.equal(event.api, 'fs.openSync'); assert.equal(event.family, 'open'); assert.equal(event.outcome, 'threw');
    assert.equal(event.nativeError.code, 'ENOENT'); assert.equal(event.role, 'registered-reader-member-absent');
    assert.equal(event.registeredAbsenceVerified, true); assert.equal(event.registeredAbsenceAtEntry.allAncestorsUnsettled, true);
    assert.equal(event.registeredAbsenceAtEntry.metadata.childLstat, 'ENOENT');
    assert.equal(event.registeredAbsenceAfter.childLstat, 'ENOENT'); assert.equal(event.spanIds.length, 2);
    assert.deepEqual(event.registeredAbsenceAtEntry.metadata.targetIdentity, s.targetIdentity);
    assert.deepEqual(event.registeredAbsenceAfter.targetIdentity, s.targetIdentity);
    assert.equal(event.attributionComplete, true);
  }
});

test('E05 observer unit: unlisted and request-Q native ENOENT remain protected unknowns', { skip: WIN_SKIP_MODES, concurrency: false }, t => {
  const f = unitFixture(t); f.install(); f.start();
  const paths = [join(f.storage, `${f.stem}.unlisted.json`), join(f.storage, `${f.stem}.request-${'cd'.repeat(32)}.json`)];
  f.span(() => { for (const path of paths) requireENOENT(path); });
  const s = f.finish('unlisted-and-Q-native-ENOENT');
  assert.equal(s.unknownAttributions, 2); assert.equal(s.events.length, 2);
  assert.equal(s.targetOpenEntries, 0); assert.equal(s.targetReadEntries, 0);
  for (const event of s.events) {
    assert.equal(event.role, 'unknown'); assert.equal(event.nativeError.code, 'ENOENT');
    assert.equal(event.attributionComplete, false); assert.equal(Object.hasOwn(event, 'registeredAbsenceVerified'), false);
  }
});

test('E05 observer unit: successful symlink FD identity to H wins over registered absence', { skip: WIN_SKIP_MODES, concurrency: false }, t => {
  const f = unitFixture(t); f.install(); f.start();
  const alias = f.absentMemberPaths[0]; fs.symlinkSync(f.historyFile, alias);
  let bytes;
  f.span(() => {
    const fd = fs.openSync(alias, fs.constants.O_RDONLY);
    try { bytes = fs.readFileSync(fd); } finally { fs.closeSync(fd); }
  });
  const s = f.finish('registered-path-became-H-alias', { bytes: bytes.length, sha256: hash(bytes) });
  assert.deepEqual(bytes, f.history); assert.equal(hash(bytes), hash(f.history));
  assert.equal(s.targetOpenEntries, 1); assert.ok(s.targetReadEntries >= 1);
  assert.equal(s.unknownAttributions, 0); assert.deepEqual(s.errors, []);
  assert.equal(s.events.filter(e => e.registeredAbsenceVerified === true).length, 0);
  const open = s.events.find(e => e.api === 'fs.openSync');
  assert.equal(open.role, 'target-H'); assert.equal(open.outcome, 'returned');
  assert.equal(open.registeredAbsenceAtEntry.metadata, null);
  for (const event of s.events.filter(e => e.family === 'read')) {
    assert.equal(event.role, 'target-H'); assert.deepEqual(event.identity, s.targetIdentity);
  }
});

test('E05 observer unit: actual chmod-denied EACCES is never registered absence', { skip: WIN_SKIP_MODES, concurrency: false }, t => {
  const f = unitFixture(t), observer = f.install(); f.start();
  const path = f.absentMemberPaths[0]; fs.writeFileSync(path, 'not history', { mode: 0o600 }); fs.chmodSync(path, 0o000);
  let result;
  try { result = f.span(() => nativeOpen(path)); }
  finally { fs.chmodSync(path, 0o600); }
  // Privileged/platform environments may bypass mode bits. Preserve their
  // actual result as a setup failure: never synthesize EACCES or claim a pass.
  if (result.outcome === 'returned') fs.closeSync(result.value);
  const control = unitControlPartition(observer.snapshot());
  const s = f.finish('genuine-chmod-permission-control', {
    nativeOutcome: result.outcome, nativeCode: result.error?.code ?? null,
    eaccesQualified: result.outcome === 'threw' && result.error.code === 'EACCES',
    controlSpanId: control.span.id, controlEntryIds: control.span.entryIds,
    unscopedPreparationEvents: control.unscopedPreparationEvents,
  });
  assert.equal(result.outcome, 'threw', 'environment did not produce genuine EACCES');
  assert.equal(result.error.code, 'EACCES', 'preserve unsupported native permission result');
  assert.equal(s.unknownAttributions, 1); assert.equal(control.entries.length, 1);
  const [event] = control.entries;
  assert.equal(event.role, 'unknown'); assert.equal(event.nativeError.code, 'EACCES');
  assert.equal(event.outcome, 'threw'); assert.equal(event.attributionComplete, false); assert.equal(event.unknownRecorded, true);
  assert.equal(Object.hasOwn(event, 'registeredAbsenceVerified'), false);
});

test('E05 observer unit: replaced canonical parent keeps actual ENOENT unknown', { skip: WIN_SKIP_MODES, concurrency: false }, t => {
  const f = unitFixture(t); f.install(); f.start();
  fs.renameSync(f.storage, join(f.root, 'old-g1-storage')); fs.mkdirSync(f.storage, { mode: 0o700 });
  f.span(() => requireENOENT(f.absentMemberPaths[0]));
  const s = f.finish('changed-parent-native-ENOENT');
  assert.equal(s.events.length, 1); assert.equal(s.unknownAttributions, 1);
  assert.equal(s.events[0].registeredAbsenceAtEntry.metadata, null);
  assert.equal(s.events[0].role, 'unknown'); assert.equal(s.events[0].nativeError.code, 'ENOENT');
});

test('E05 observer unit: changed target-H identity keeps actual ENOENT unknown', { skip: WIN_SKIP_MODES, concurrency: false }, t => {
  const f = unitFixture(t), observer = f.install(); f.start();
  fs.renameSync(f.historyFile, join(f.root, 'old-history.jsonl'));
  fs.writeFileSync(f.historyFile, f.history, { mode: 0o600 });
  f.span(() => requireENOENT(f.absentMemberPaths[0]));
  const control = unitControlPartition(observer.snapshot());
  const s = f.finish('changed-target-identity-native-ENOENT', {
    controlSpanId: control.span.id, controlEntryIds: control.span.entryIds,
    unscopedPreparationEvents: control.unscopedPreparationEvents,
  });
  assert.equal(control.entries.length, 1); assert.equal(s.unknownAttributions, 1);
  const [event] = control.entries;
  assert.equal(event.registeredAbsenceAtEntry.metadata, null);
  assert.equal(event.role, 'unknown'); assert.equal(event.nativeError.code, 'ENOENT');
  assert.equal(event.outcome, 'threw'); assert.equal(event.attributionComplete, false); assert.equal(event.unknownRecorded, true);
  assert.equal(Object.hasOwn(event, 'registeredAbsenceVerified'), false);
});

test('E05 observer unit: settled outer ancestor keeps pending-inner descendant ENOENT unknown', { skip: WIN_SKIP_MODES, concurrency: false }, async t => {
  const f = unitFixture(t); f.install(); f.start();
  let release; const gate = new Promise(resolve => { release = resolve; });
  const outer = f.enter('observer-unit-outer'), inner = f.enter('observer-unit-inner');
  const pending = gate.then(() => requireENOENT(f.absentMemberPaths[0]));
  f.leave(inner); f.leave(outer); f.settle(outer); release();
  try { await pending; } finally { f.settle(inner); }
  const s = f.finish('late-descendant-with-pending-inner-and-settled-outer');
  assert.equal(s.events.length, 1); assert.equal(s.unknownAttributions, 1);
  assert.equal(s.events[0].spanIds.length, 2);
  assert.equal(s.events[0].registeredAbsenceAtEntry.allAncestorsUnsettled, false);
  assert.equal(s.events[0].role, 'unknown'); assert.equal(s.events[0].nativeError.code, 'ENOENT');
  assert.ok(s.events[0].sequence > s.spans[0].exitSequence);
  assert.ok(s.events[0].sequence < s.spans[1].exitSequence);
});

test('E05 observer unit: no explicit registration grants no G1 or G2 prefix waiver', { concurrency: false }, t => {
  const f = unitFixture(t); f.install({ absentMemberPaths: [] }); f.start();
  f.span(() => requireENOENT(f.absentMemberPaths[0]));
  const s = f.finish('default-no-registration');
  assert.deepEqual(s.absentMemberRegistration, []); assert.equal(s.unknownAttributions, 1);
  assert.equal(s.events[0].role, 'unknown'); assert.equal(s.events[0].nativeError.code, 'ENOENT');
});

test('E05 observer unit: dangling child link is rejected at registration', { skip: WIN_SKIP_SYMLINK, concurrency: false }, t => {
  const f = unitFixture(t); fs.symlinkSync(join(f.root, 'does-not-exist'), f.absentMemberPaths[0]);
  const observer = f.install();
  assert.throws(() => observer.bindCanonicalHistory(f.historyFile), /reader member is not independently absent/);
  assert.equal(observer.snapshot().captureEnabled, false);
});

test('E05 observer unit: noncanonical parent alias is rejected at registration', { skip: WIN_SKIP_SYMLINK, concurrency: false }, t => {
  const f = unitFixture(t), alias = join(f.root, 'g1-storage-alias'); fs.symlinkSync(f.storage, alias);
  const observer = f.install({ absentMemberPaths: SUFFIXES.map(suffix => join(alias, `${f.stem}.${suffix}`)) });
  assert.throws(() => observer.bindCanonicalHistory(f.historyFile), /noncanonical or changed absent member parent/);
  assert.equal(observer.snapshot().captureEnabled, false);
});

test('E05 observer unit: request-Q cannot replace a registered fixed member', { skip: WIN_SKIP_MODES, concurrency: false }, t => {
  const f = unitFixture(t), paths = [...f.absentMemberPaths]; paths[4] = join(f.storage, `${f.stem}.request-${'cd'.repeat(32)}.json`);
  const observer = f.install({ absentMemberPaths: paths });
  assert.throws(() => observer.bindCanonicalHistory(f.historyFile), /unlisted absent reader member/);
  assert.equal(observer.snapshot().captureEnabled, false);
});

test('E05 observer unit: sidefilePaths retains its existing present-only semantics', { concurrency: false }, t => {
  const f = unitFixture(t), observer = f.install({ absentMemberPaths: [], sidefilePaths: [f.absentMemberPaths[0]] });
  assert.throws(() => observer.bindCanonicalHistory(f.historyFile), error => error.code === 'ENOENT');
  assert.deepEqual(observer.snapshot().absentMemberRegistration, []);
  assert.equal(observer.snapshot().captureEnabled, false);
});
