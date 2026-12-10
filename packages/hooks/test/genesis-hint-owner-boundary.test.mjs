// Ordinary Hooks reader boundary only: no bounded backend/model qualification.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import * as core from '@ramex-labs/irontrellis';
import * as adapter from '@ramex-labs/irontrellis/adapter';
import { FORMAT1_TEST_TOOLING } from '@ramex-labs/irontrellis/internal-format1';
import { HISTORY_READS, storeCounters, resetStoreCountersForTests } from '@ramex-labs/irontrellis/test-seams';
import { configuration, currentState } from '../../core/dist/owner.js';
import { pendingOwnerKeyPathFor } from '../../core/dist/signer.js';
import { tracked } from '../../core/test/support/tmp.mjs';
import { startFakeWitness } from '../../core/test/helpers/fake-witness.mjs';
import { openOwner } from '../src/hook.ts';
import { validateConfig } from '../src/config.ts';

function directory(t) {
  const dir = tracked(realpathSync(mkdtempSync(join(tmpdir(), 'hooks-hint-')))); // canonical: the hooks name the history by its real path (macOS: /var -> /private/var)
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}
function save(dir, name, value, history) {
  const out = process.env.HOOK_HINT_EVIDENCE ?? join(dir, 'evidence');
  mkdirSync(out, { recursive: true, mode: 0o700 });
  writeFileSync(join(out, `${name}.json`), `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600 });
  if (history !== undefined && existsSync(history)) writeFileSync(join(out, `${name}.jsonl`), readFileSync(history), { mode: 0o600 });
}
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
function governedBytes(history) {
  const dir = join(history, '..'), name = basename(history);
  return Object.fromEntries(readdirSync(dir).filter(n => n === name || n === `${name}.head` || n === `${name}.anchors` || n.startsWith(`${name}.owner-`))
    .sort().map(n => [n, sha(readFileSync(join(dir, n)))]));
}
function hookConfig(f, extra = {}) {
  return validateConfig({ history: f.local.historyFile, owner: f.local.owner, controller: f.local.controller, agentId: 'bea',
    policy: { readOnly: [], sideEffecting: [] }, ...extra }, join(f.dir, 'irontrellis-hook.json'));
}
async function fixture(t, { format = core.TRELLIS2_FORMAT, witness = false } = {}) {
  const dir = directory(t), local = { historyFile: join(dir, 'history.jsonl'), domain: core.createLocalDomain({ format }), owner: 'operations', controller: 'operator', now: () => 100, witness };
  const owner = await core.createLocalOwner({ ...local, ...(format === core.TRELLIS2_FORMAT ? {} : { format, [FORMAT1_TEST_TOOLING]: true }) });
  try {
    await owner.createAgent({ id: 'bea' });
    await owner.createRole({ id: 'reviewer' });
    if (format === core.TRELLIS2_FORMAT) await owner.checkpoint({ checkpointId: 'hint-checkpoint' });
    await owner.flush();
  } finally { owner.close(); }
  return { dir, local };
}
function withoutSnapshot(history) {
  // Force the ordinary reader's documented full-replay fallback for corruption
  // contrasts. The separate valid control pins the default snapshot-resume path.
  for (const suffix of ['.state', '.state.journal']) rmSync(history + suffix, { force: true });
}
function view(error) {
  return { code: error.code, reason: error.message,
    detail: error.detail === undefined ? { present: false } : { present: true, value: error.detail } };
}
function fullFailure(history, extra = {}) {
  let store, error;
  try { store = core.openHistoryStore(history, { trust: 'FULL_REPLAY', witness: false, ...extra }); store.state(); }
  catch (caught) { error = caught; }
  finally { store?.close(); }
  assert.ok(error instanceof Error && typeof error.code === 'string');
  return view(error);
}
function observe(work) {
  const before = Object.getOwnPropertyDescriptor(HISTORY_READS, 'beginEntry'), entries = [];
  Object.defineProperty(HISTORY_READS, 'beginEntry', { configurable: true, enumerable: true, value(metadata) {
    entries.push({ entry: metadata.entry, historyPath: metadata.historyPath });
    return before?.value?.(metadata);
  } });
  let value, failure;
  try { value = work(); } catch (error) { failure = error; }
  finally { if (before === undefined) delete HISTORY_READS.beginEntry; else Object.defineProperty(HISTORY_READS, 'beginEntry', before); }
  return { value, failure, entries };
}
function refusal(config, now = () => 100, purpose = 'enforce', warning = () => {}) {
  const observed = observe(() => openOwner(config, now, purpose, warning));
  observed.value?.close();
  assert.ok(observed.failure instanceof Error, 'the ordinary Hooks open refuses');
  return { ...observed, verdict: view(observed.failure) };
}
async function fault(t, name, mutate, configuredDomain = false) {
  const f = await fixture(t), lines = readFileSync(f.local.historyFile, 'utf8').trimEnd().split('\n');
  const position = mutate(lines); writeFileSync(f.local.historyFile, `${lines.join('\n')}\n`); withoutSnapshot(f.local.historyFile);
  const before = governedBytes(f.local.historyFile), canonical = fullFailure(f.local.historyFile), warnings = [];
  const cfg = hookConfig(f, configuredDomain ? { domain: f.local.domain } : {});
  const opened = refusal(cfg, f.local.now, 'enforce', text => warnings.push(text));
  save(f.dir, name, { canonical, actual: opened.verdict, warnings, configuredDomain }, f.local.historyFile);
  assert.equal(canonical.code, 'INVALID_HISTORY'); assert.equal(canonical.detail.value.position, position);
  assert.deepEqual(opened.verdict, canonical, 'hint absence/domain/format cannot replace full-reader code, reason or position');
  assert.deepEqual(warnings, []); assert.deepEqual(governedBytes(f.local.historyFile), before);
}

for (const configured of [false, true]) test(`Hooks malformed line0 with ${configured ? 'configured' : 'omitted'} domain preserves the full-reader verdict`, t => fault(t, `malformed-${configured}`, lines => {
  lines[0] = '{not-json'; return 0;
}, configured));
for (const place of ['middle', 'last']) test(`Hooks parseable line0 does not hide a ${place} defect`, t => fault(t, place, lines => {
  const p = place === 'middle' ? 2 : lines.length - 1, record = JSON.parse(lines[p]); record.recordHash = `0x${'00'.repeat(32)}`; lines[p] = JSON.stringify(record); return p;
}));
test('Hooks misleading format cannot select readonly policy before the full-reader integrity refusal', t => fault(t, 'misleading-format', lines => {
  const record = JSON.parse(lines[0]); record.version = 'irontrellis-portable-file-store/1'; lines[0] = JSON.stringify(record); return 0;
}));
test('Hooks missing claimed genesis domain cannot supply a generic hint error', t => fault(t, 'missing-genesis-domain', lines => {
  const record = JSON.parse(lines[0]); delete record.event.data.domain; lines[0] = JSON.stringify(record); return 0;
}));

test('Hooks absent and empty histories use the ordinary reader verdict without a guessed domain', t => {
  const dir = directory(t);
  for (const kind of ['absent', 'empty']) {
    const history = join(dir, `${kind}.jsonl`); if (kind === 'empty') writeFileSync(history, '');
    const cfg = validateConfig({ history, owner: 'operations', controller: 'operator', agentId: 'bea', policy: { readOnly: [], sideEffecting: [] } }, join(dir, 'config.json'));
    const canonical = fullFailure(history), actual = refusal(cfg).verdict;
    save(dir, kind, { canonical, actual }, history);
    assert.equal(canonical.code, 'HISTORY_EMPTY'); assert.deepEqual(actual, canonical);
    assert.equal(existsSync(history), kind === 'empty');
  }
});

for (const mismatch of ['domain', 'owner']) test(`Hooks wrong configured ${mismatch} preserves Core profile refusal before older-format policy`, async t => {
  const f = await fixture(t, { format: core.TRELLIS_FORMAT });
  const extra = mismatch === 'domain' ? { domain: core.createLocalDomain({ format: core.TRELLIS_FORMAT }) } : { domain: f.local.domain, owner: 'wrong-owner' };
  const before = governedBytes(f.local.historyFile), cfg = hookConfig(f, extra), warnings = [];
  const store = core.openHistoryStore(f.local.historyFile, { trust: 'FULL_REPLAY', witness: false });
  let canonical;
  try { currentState(store, configuration({ ...f.local, ...extra })); }
  catch (error) { canonical = view(error); }
  finally { store.close(); }
  assert.equal(canonical.code, 'PROFILE_MISMATCH');
  const actual = refusal(cfg, f.local.now, 'enforce', w => warnings.push(w)).verdict;
  save(f.dir, `wrong-${mismatch}`, { canonical, actual, warnings }, f.local.historyFile);
  assert.deepEqual(actual, canonical); assert.deepEqual(warnings, []); assert.deepEqual(governedBytes(f.local.historyFile), before);
});

test('Hooks one-store valid resume derives only an omitted domain and retains configured domain/history identity', async t => {
  const f = await fixture(t), before = governedBytes(f.local.historyFile), raw = core.readGenesisLine(f.local.historyFile);
  assert.ok(existsSync(`${f.local.historyFile}.state`), 'fixture has its real signed snapshot');
  const historyId = core.historyIdOfGenesis(raw.event), results = [];
  for (const extra of [{}, { domain: f.local.domain, historyId }]) {
    resetStoreCountersForTests();
    const observed = observe(() => openOwner(hookConfig(f, extra), f.local.now));
    try {
      assert.equal(observed.failure, undefined); assert.equal(observed.value.format, core.TRELLIS2_FORMAT);
      assert.doesNotThrow(() => observed.value.handover('bea'));
      const constructors = observed.entries.filter(x => x.entry === 'store/constructor/entry');
      assert.equal(constructors.length, 1); assert.equal(storeCounters.resumes, 1); assert.equal(storeCounters.fullReplays, 0);
      results.push({ configured: Object.hasOwn(extra, 'domain'), constructors: constructors.length, resumes: storeCounters.resumes, fullReplays: storeCounters.fullReplays });
    } finally { observed.value?.close(); }
  }
  const bad = hookConfig(f, { historyId: `0x${'00'.repeat(32)}` });
  const canonical = fullFailure(f.local.historyFile, { historyId: bad.historyId }), actual = refusal(bad).verdict;
  assert.equal(canonical.code, 'HISTORY_IDENTITY_MISMATCH'); assert.deepEqual(actual, canonical);
  assert.deepEqual(governedBytes(f.local.historyFile), before);
  save(f.dir, 'one-store-resume', { historyId, results, configuredIdentityMismatch: actual }, f.local.historyFile);
});

test('Hooks verified legacy and format1 policy keeps opt-in/admin readonly behavior and warning text', async t => {
  for (const [format, reason] of [[core.LEGACY_FORMAT, 'LEGACY'], [core.TRELLIS_FORMAT, 'FORMAT_1']]) {
    const f = await fixture(t, { format }), before = governedBytes(f.local.historyFile);
    const blocked = refusal(hookConfig(f), f.local.now).verdict;
    assert.equal(blocked.code, 'FORMAT_READ_ONLY'); assert.equal(blocked.detail.value.reason, reason);
    for (const [purpose, optIn, warningCount] of [['enforce', true, 1], ['admin', false, 0]]) {
      const warnings = [], handle = openOwner(hookConfig(f, { enforceFromReadOnlyHistory: optIn }), f.local.now, purpose, w => warnings.push(w));
      try {
        assert.equal(handle.format, format); assert.doesNotThrow(() => handle.handover('bea'));
        await assert.rejects(handle.createAgent({ id: 'must-not-write' }), error => error.code === 'FORMAT_READ_ONLY' && error.detail.reason === reason);
        assert.equal(warnings.length, warningCount);
        if (warningCount) assert.equal(warnings[0], core.enforcementWarning(f.local.historyFile, format, true));
      } finally { handle.close(); }
    }
    assert.deepEqual(governedBytes(f.local.historyFile), before);
    save(f.dir, reason, { format, reason, readonlyAndWarningContracts: true }, f.local.historyFile);
  }
});

test('Hooks valid older genesis with malformed pin preserves the canonical reader refusal before readonly policy', async t => {
  for (const format of [core.LEGACY_FORMAT, core.TRELLIS_FORMAT]) {
    const f = await fixture(t, { format });
    writeFileSync(`${f.local.historyFile}.head`, '{not-json\n');
    const before = governedBytes(f.local.historyFile), canonical = fullFailure(f.local.historyFile), warnings = [];
    const actual = refusal(hookConfig(f), f.local.now, 'enforce', w => warnings.push(w)).verdict;
    assert.equal(canonical.code, 'ROLLBACK_DETECTED');
    save(f.dir, format === core.LEGACY_FORMAT ? 'legacy-bad-pin' : 'format1-bad-pin', { canonical, actual, warnings }, f.local.historyFile);
    assert.deepEqual(actual, canonical); assert.deepEqual(warnings, []); assert.deepEqual(governedBytes(f.local.historyFile), before);
  }
});

test('Hooks older enforcement refusal does not settle genuinely prepared key files', async t => {
  const f = await fixture(t, { format: core.TRELLIS_FORMAT });
  const writer = core.openLocalOwner({ ...f.local, format: core.TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true });
  let prepared;
  try { prepared = await writer.prepareOwnerKeyRotation({ reason: 'hint policy order' }); await writer.flush(); }
  finally { writer.close(); }
  const pending = pendingOwnerKeyPathFor(f.local.historyFile); assert.equal(existsSync(pending), true);
  const before = governedBytes(f.local.historyFile), actual = refusal(hookConfig(f), f.local.now).verdict;
  assert.equal(actual.code, 'FORMAT_READ_ONLY'); assert.equal(existsSync(pending), true);
  assert.deepEqual(governedBytes(f.local.historyFile), before);
  save(f.dir, 'policy-before-settlement', { actual, stagedKeyStillPresent: true, preparedEventId: prepared.event.id });
});

test('Hooks warning failure closes its genuine owned store and preserves the first error even if close throws', async t => {
  const f = await fixture(t, { format: core.TRELLIS_FORMAT }), before = governedBytes(f.local.historyFile);
  const probe = core.openHistoryStore(f.local.historyFile, { trust: 'FULL_REPLAY', witness: false }), prototype = Object.getPrototypeOf(probe);
  const storePath = probe.path; probe.close(); const descriptor = Object.getOwnPropertyDescriptor(prototype, 'close');
  const warningFailure = new Error('TEST_WARNING_FAILURE'), cleanupFailure = new Error('TEST_CLOSE_FAILURE');
  let calls = 0, closed;
  Object.defineProperty(prototype, 'close', { ...descriptor, value: function () {
    if (this.path !== storePath) return descriptor.value.call(this);
    calls++; closed = this; descriptor.value.call(this); throw cleanupFailure;
  } });
  let observed;
  try { observed = observe(() => openOwner(hookConfig(f, { enforceFromReadOnlyHistory: true }), f.local.now, 'enforce', () => { throw warningFailure; })); }
  finally { Object.defineProperty(prototype, 'close', descriptor); }
  assert.equal(observed.failure, warningFailure); assert.equal(calls, 1);
  assert.throws(() => closed.state(), error => error.code === 'READ_UNAVAILABLE');
  assert.deepEqual(governedBytes(f.local.historyFile), before);
  save(f.dir, 'warning-cleanup', { ownedCloseCalls: calls, originalWarningPreserved: true, closedStoreRefusesRead: true });
});

test('Hooks narrow host entry validates domain-independent settings before any store opens and does not widen public openLocalOwner', async t => {
  const f = await fixture(t);
  assert.equal(typeof adapter.openHistoryBoundLocalOwner, 'function');
  const base = { historyFile: f.local.historyFile, owner: f.local.owner, controller: f.local.controller, now: f.local.now,
    purpose: 'enforce', enforceFromReadOnlyHistory: false, onWarning() {} };
  for (const extra of [{ owner: 1 }, { now: null }, { purpose: 'unknown' }, { onWarning: 1 }, { historyId: 'wrong' }, { domain: {} }, { acceptRollback: true }]) {
    const result = observe(() => adapter.openHistoryBoundLocalOwner({ ...base, ...extra }));
    assert.equal(result.failure.code, 'INVALID_INPUT'); assert.equal(result.entries.some(x => x.entry === 'store/constructor/entry'), false);
  }
  const ordinary = observe(() => core.openLocalOwner({ historyFile: f.local.historyFile, owner: f.local.owner, controller: f.local.controller, now: f.local.now }));
  assert.equal(ordinary.failure.code, 'INVALID_INPUT'); assert.equal(ordinary.entries.some(x => x.entry === 'store/constructor/entry'), false);
});

test('Hooks one-store requireOnOpen still returns the ordinary deferred owner and checks its real HTTP witness before reads', async t => {
  const witness = await startFakeWitness({ name: 'hooks-hint-witness', seed: 193617 });
  t.after(() => witness.close());
  const policy = { witnesses: [{ url: witness.url, verifierKey: witness.verifierKey }], quorum: 1, mode: 'sync', maxUnwitnessedEvents: 1000, requireOnOpen: true, cacheMs: 0 };
  const f = await fixture(t, { witness: policy }), before = governedBytes(f.local.historyFile);
  // cacheMs: 0 does not discard this process's verified witness view: Core
  // deliberately keeps it usable for at least 1000 ms. Establish the actual
  // uncached NOT_CHECKED precondition before observing the single Hooks open.
  const fixtureClosedAt = Date.now();
  await new Promise(resolve => setTimeout(resolve, 1100));
  const ageAfterCloseMs = Date.now() - fixtureClosedAt;
  assert.ok(ageAfterCloseMs > 1000);
  const requestsBeforeProbe = witness.state.requests.length;
  const probe = core.openHistoryStore(f.local.historyFile);
  try {
    assert.equal(probe.witnessStatus()?.checkRequired, true);
    assert.throws(() => probe.state(), error => error.code === 'WITNESS_UNAVAILABLE' && error.detail.reason === 'NOT_CHECKED');
  } finally { probe.close(); }
  assert.equal(witness.state.requests.length, requestsBeforeProbe, 'the prerequisite reader does not contact the witness');
  save(f.dir, 'require-on-open-precondition', { ageAfterCloseMs, checkRequired: true, ordinaryReaderNotChecked: true, requestsBeforeProbe });
  const observed = observe(() => openOwner(hookConfig(f), f.local.now));
  assert.equal(observed.failure, undefined); const handle = observed.value;
  try {
    assert.equal(observed.entries.filter(x => x.entry === 'store/constructor/entry').length, 1);
    assert.throws(() => handle.handover('bea'), error => error.code === 'WITNESS_UNAVAILABLE' && error.detail.reason === 'NOT_CHECKED');
    await handle.checkWitnesses(); assert.doesNotThrow(() => handle.handover('bea'));
  } finally { handle.close(); }
  assert.deepEqual(governedBytes(f.local.historyFile), before);
  save(f.dir, 'require-on-open', { oneStore: true, deferredReadRefused: true, readAfterRealWitnessCheck: true });
});
