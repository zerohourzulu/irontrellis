// Sec 20261112T193617Z Q2: the shared ordinary reader, never a line-0 hint,
// supplies the final fault verdict and the identity pinned by the shared owner.
import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { HISTORY_READS } from '#test-seams';
import { tracked } from './support/tmp.mjs';
import * as core from '../src/index.ts';
import { openGatewaySharedCore, openHistoryStore, readGenesisLine } from '../src/store.ts';
import { EngineError } from '../src/errors.ts';
import { FORMAT1_TEST_TOOLING } from '../src/internal-format1.ts';
import { generateKeyPair, signHashWith } from '../src/crypto/suites.ts';

function directory(t) {
  const path = tracked(mkdtempSync(join(tmpdir(), 'genesis-hint-')));
  t.after(() => rmSync(path, { recursive: true, force: true }));
  return path;
}
function evidence(dir, name, value, historyFile) {
  const out = process.env.GENESIS_HINT_EVIDENCE === undefined ? join(dir, 'evidence') : process.env.GENESIS_HINT_EVIDENCE;
  mkdirSync(out, { recursive: true, mode: 0o700 });
  writeFileSync(join(out, `${name}.json`), `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600 });
  if (historyFile !== undefined && existsSync(historyFile)) writeFileSync(join(out, `${name}.jsonl`), readFileSync(historyFile), { mode: 0o600 });
}
function options(dir, historyFile = join(dir, 'history.jsonl'), domain = core.createLocalDomain()) {
  return { historyFile, domain, owner: 'operations', controller: 'operator', now: () => 100, witness: false };
}
async function fixture(t, domain = core.createLocalDomain()) {
  const dir = directory(t), local = options(dir, join(dir, 'history.jsonl'), domain), pair = generateKeyPair('ed25519', 'hint-session');
  const owner = await core.createLocalAttemptOwner(local);
  try {
    await owner.createAgent({ id: 'bea' });
    await owner.createRole({ id: 'reviewer' });
    await owner.appoint({ agent: 'bea', role: 'reviewer', tenure: 'shift:1', number: 1 });
    await owner.admitRuntime({ session: 'session:1', agent: 'bea', epoch: 1, key: 'key:1', credential: pair.credential, expiresAt: 10000 });
    await owner.flush();
  } finally { owner.close(); }
  return { dir, local: { ...local, session: 'session:1', signHash: signHashWith(pair) } };
}
const failureView = error => ({ name: error.name, code: error.code, reason: error.message, detail: error.detail });
function fullReaderFailure(local) {
  let store, failure;
  try {
    store = openHistoryStore(local.historyFile, { trust: 'FULL_REPLAY', witness: false, historyId: local.historyId });
    store.state();
  } catch (error) { failure = error; }
  finally { store?.close(); }
  assert.ok(failure instanceof EngineError, 'ordinary FULL_REPLAY must supply an authentic refusal');
  return failureView(failure);
}
async function sharedFailure(local) {
  let shared, failure;
  try { shared = await openGatewaySharedCore(local); }
  catch (error) { failure = error; }
  finally { await shared?.close(); }
  assert.ok(failure instanceof Error && typeof failure.code === 'string', 'shared initialization must refuse');
  return failureView(failure);
}
async function parity(t, name, mutate, { hintAbsent = false, expectedPosition } = {}) {
  const f = await fixture(t), lines = readFileSync(f.local.historyFile, 'utf8').trimEnd().split('\n');
  const position = mutate(lines);
  writeFileSync(f.local.historyFile, `${lines.join('\n')}\n`);
  const before = readFileSync(f.local.historyFile), hint = readGenesisLine(f.local.historyFile);
  if (hintAbsent) assert.equal(hint, undefined); else assert.ok(hint, 'parseable line 0 remains only a hint');
  const canonical = fullReaderFailure(f.local);
  assert.equal(canonical.code, 'INVALID_HISTORY');
  assert.equal(canonical.detail.position, expectedPosition ?? position);
  const shared = await sharedFailure(f.local);
  evidence(f.dir, name, { canonical, shared, hintPresent: hint !== undefined }, f.local.historyFile);
  assert.deepEqual(shared, canonical, 'exact code, reason, and position come from the ordinary FULL_REPLAY reader');
  assert.deepEqual(readFileSync(f.local.historyFile), before, 'the refused open never appends or repairs history');
}

test('shared gateway malformed line 0 preserves the full reader code, reason and position when the hint is absent', t => parity(t, 'malformed-line0', lines => {
  lines[0] = '{not-json'; return 0;
}, { hintAbsent: true }));

for (const location of ['middle', 'last']) test(`shared gateway parseable line 0 cannot confer a pass over a ${location} defect`, t => parity(t, `${location}-defect`, lines => {
  const position = location === 'middle' ? 2 : lines.length - 1, record = JSON.parse(lines[position]);
  record.recordHash = `0x${'00'.repeat(32)}`;
  lines[position] = JSON.stringify(record);
  return position;
}));

test('shared gateway misleading format hint cannot replace the full reader integrity refusal with FORMAT_READ_ONLY', t => parity(t, 'misleading-format', lines => {
  const record = JSON.parse(lines[0]); record.version = 'irontrellis-portable-file-store/1';
  lines[0] = JSON.stringify(record); return 0;
}));

test('shared gateway claimed genesis data never supplies a trusted history identity before full validation', t => parity(t, 'misleading-genesis', lines => {
  const record = JSON.parse(lines[0]); record.event.data.domain.unvalidatedHint = 'not-a-trusted-identity';
  lines[0] = JSON.stringify(record); return 0;
}));

test('shared gateway absent and empty histories preserve the ordinary reader HISTORY_EMPTY refusal', async t => {
  const dir = directory(t), pair = generateKeyPair('ed25519', 'empty-hint-session');
  for (const kind of ['absent', 'empty']) {
    const local = { ...options(dir, join(dir, `${kind}.jsonl`)), session: 'session:1', signHash: signHashWith(pair) };
    if (kind === 'empty') writeFileSync(local.historyFile, '');
    assert.equal(readGenesisLine(local.historyFile), undefined);
    const canonical = fullReaderFailure(local), shared = await sharedFailure(local);
    evidence(dir, kind, { canonical, shared }, local.historyFile);
    assert.equal(canonical.code, 'HISTORY_EMPTY');
    assert.deepEqual(shared, canonical);
    assert.equal(existsSync(local.historyFile), kind === 'empty', 'the read must not create an absent history');
  }
});

test('shared gateway validated format-2 identity equals historyIdOfGenesis and the record-chain vector with explicit or omitted historyId', async t => {
  const f = await fixture(t), hint = readGenesisLine(f.local.historyFile), store = openHistoryStore(f.local.historyFile, { trust: 'FULL_REPLAY', witness: false });
  let validatedId;
  try {
    assert.equal(store.loadedBy(), 'FULL_REPLAY');
    validatedId = store.state().eventHistoryHashes[0];
    assert.equal(validatedId, core.historyIdOfGenesis(hint.event));
    assert.equal(validatedId, JSON.parse(readFileSync(f.local.historyFile, 'utf8').split('\n')[0]).recordHash);
  } finally { store.close(); }
  // This is the existing architect's fixed vector, not another generated
  // historyId implementation or a widened projection API.
  const vectorFile = join(import.meta.dirname, '../../../conformance/v2-g3/histories/budget-v2.jsonl');
  const vector = JSON.parse(readFileSync(vectorFile, 'utf8').split('\n')[0]);
  const vectorStore = openHistoryStore(vectorFile, { trust: 'FULL_REPLAY', witness: false, allowUnpinned: true });
  try {
    assert.equal(core.historyIdOfGenesis(vector.event), vector.recordHash);
    assert.equal(vectorStore.state().eventHistoryHashes[0], vector.recordHash);
  } finally { vectorStore.close(); }
  const before = readFileSync(f.local.historyFile), observed = [];
  for (const extra of [{}, { historyId: validatedId }]) {
    const shared = await openGatewaySharedCore({ ...f.local, ...extra });
    try {
      assert.equal(shared.facts().historyId, validatedId);
      assert.equal(shared.historyHashAt(0), validatedId);
      observed.push(shared.facts());
    } finally { await shared.close(); }
  }
  assert.deepEqual(observed[0], observed[1], 'valid explicit and omitted history identity retain identical public facts');
  assert.deepEqual(readFileSync(f.local.historyFile), before);
  evidence(f.dir, 'valid-format2-identity', { validatedId, vectorRecordHash: vector.recordHash, explicitAndOmittedFactsEqual: true }, f.local.historyFile);
});

test('shared gateway never pins a stale line-0 hint when the full reader opens another valid same-domain history', async t => {
  const a = await fixture(t), b = await fixture(t, a.local.domain), original = readGenesisLine(a.local.historyFile);
  assert.deepEqual(a.local.domain, b.local.domain);
  const originalFiles = ['', '.head', '.anchors'].map(suffix => ({ suffix, bytes: existsSync(a.local.historyFile + suffix) ? readFileSync(a.local.historyFile + suffix) : undefined }));
  const expected = core.historyIdOfGenesis(readGenesisLine(b.local.historyFile).event);
  assert.notEqual(core.historyIdOfGenesis(original.event), expected);
  // Existing read-entry observation seam only: switch the owned synthetic
  // public history+attestation files at constructor entry, after any old hint.
  // No private replay state, fake store or new production seam is involved.
  assert.deepEqual(Reflect.ownKeys(HISTORY_READS), []);
  let switches = 0, fault;
  Object.defineProperty(HISTORY_READS, 'beginEntry', { configurable: true, enumerable: true, value(metadata) {
    if (metadata.entry !== 'store/constructor/entry' || metadata.historyPath !== a.local.historyFile || switches !== 0) return;
    switches++;
    try {
      for (const suffix of ['', '.head', '.anchors']) {
        const from = b.local.historyFile + suffix, to = a.local.historyFile + suffix;
        if (existsSync(from)) writeFileSync(to, readFileSync(from)); else rmSync(to, { force: true });
      }
    } catch (error) { fault = error; }
  } });
  let shared, failure;
  try { shared = await openGatewaySharedCore({ ...b.local, historyFile: a.local.historyFile }); }
  catch (error) { failure = error; }
  finally { delete HISTORY_READS.beginEntry; }
  try {
    assert.equal(fault, undefined); assert.equal(switches, 1, 'the real owned store constructor was reached');
    evidence(a.dir, 'stale-hint', { switches, expected, observedFailure: failure === undefined ? null : failureView(failure) }, a.local.historyFile);
    assert.equal(failure, undefined, 'an omitted expected identity must come from the history the full reader actually validates');
    assert.equal(shared.facts().historyId, expected); assert.equal(shared.historyHashAt(0), expected);
    for (const { suffix, bytes } of originalFiles) {
      if (bytes === undefined) rmSync(a.local.historyFile + suffix, { force: true }); else writeFileSync(a.local.historyFile + suffix, bytes);
    }
    assert.throws(() => shared.historyHashAt(0), error => error.code === 'HISTORY_IDENTITY_MISMATCH', 'the validated omitted identity remains pinned on later reload');
  } finally { await shared?.close(); }
  for (const suffix of ['', '.head', '.anchors']) {
    if (existsSync(b.local.historyFile + suffix)) writeFileSync(a.local.historyFile + suffix, readFileSync(b.local.historyFile + suffix)); else rmSync(a.local.historyFile + suffix, { force: true });
  }
  const explicitlyOld = { ...b.local, historyFile: a.local.historyFile, historyId: core.historyIdOfGenesis(original.event) };
  const canonical = fullReaderFailure(explicitlyOld), refused = await sharedFailure(explicitlyOld);
  assert.equal(canonical.code, 'HISTORY_IDENTITY_MISMATCH');
  assert.deepEqual(refused, canonical, 'a caller-specified identity remains enforced by the full reader');
  assert.deepEqual(Reflect.ownKeys(HISTORY_READS), []);
});

test('shared gateway valid legacy and format-1 files keep their verified FORMAT_READ_ONLY policy with or without enforcement opt-in', async t => {
  const dir = directory(t), pair = generateKeyPair('ed25519', 'older-hint-session');
  for (const [format, reason, name] of [[core.LEGACY_FORMAT, 'LEGACY', 'legacy'], [core.TRELLIS_FORMAT, 'FORMAT_1', 'format1']]) {
    const base = options(dir, join(dir, `${name}.jsonl`), core.createLocalDomain({ format }));
    const writer = await core.createLocalOwner({ ...base, format, [FORMAT1_TEST_TOOLING]: true });
    try { await writer.createAgent({ id: 'bea' }); await writer.flush(); } finally { writer.close(); }
    const store = openHistoryStore(base.historyFile, { trust: 'FULL_REPLAY', witness: false });
    try { assert.equal(store.state().format, format); assert.equal(store.readOnlyReason(), reason); }
    finally { store.close(); }
    const before = readFileSync(base.historyFile);
    for (const enforceFromReadOnlyHistory of [false, true]) {
      let failure, shared;
      try { shared = await openGatewaySharedCore({ ...base, session: 'session:1', signHash: signHashWith(pair), enforceFromReadOnlyHistory }); }
      catch (error) { failure = error; }
      finally { await shared?.close(); }
      assert.ok(failure instanceof EngineError); assert.equal(failure.code, 'FORMAT_READ_ONLY');
      assert.equal(failure.message, 'shared gateway owner requires format 2'); assert.deepEqual(failure.detail, { reason });
      assert.deepEqual(readFileSync(base.historyFile), before);
    }
    evidence(dir, `valid-${name}`, { format, reason, bothEnforcementOptionsRefused: true }, base.historyFile);
  }
});

// The ordinary reader explicitly ignores anchor logs for legacy format;
// only its applicable pin judgment is a refusal contrast there.
for (const [format, name, side] of [[core.LEGACY_FORMAT, 'legacy', 'pin'], [core.TRELLIS_FORMAT, 'format1', 'pin'], [core.TRELLIS_FORMAT, 'format1', 'anchors']]) {
  test(`shared gateway valid ${name} genesis with malformed ${side} preserves the full-reader side-file refusal before format policy`, async t => {
    const dir = directory(t), base = options(dir, join(dir, 'history.jsonl'), core.createLocalDomain({ format })), pair = generateKeyPair('ed25519', 'side-hint-session');
    const writer = await core.createLocalOwner({ ...base, format, [FORMAT1_TEST_TOOLING]: true });
    try { await writer.createAgent({ id: 'bea' }); await writer.flush(); } finally { writer.close(); }
    const local = { ...base, session: 'session:1', signHash: signHashWith(pair) };
    assert.equal(readGenesisLine(local.historyFile).format, format);
    writeFileSync(side === 'pin' ? `${local.historyFile}.head` : core.anchorsPathFor(local.historyFile), '{not-json\n');
    const before = readFileSync(local.historyFile), canonical = fullReaderFailure(local), shared = await sharedFailure(local);
    assert.equal(canonical.code, side === 'pin' ? 'ROLLBACK_DETECTED' : 'ANCHOR_LOG_UNREADABLE');
    evidence(dir, `${name}-bad-${side}`, { canonical, shared }, local.historyFile);
    assert.deepEqual(shared, canonical, 'accepted replay metadata must never hide a later full-reader side-file refusal');
    assert.deepEqual(readFileSync(local.historyFile), before);
  });
}
