// CHECKPOINT-ENSURE: genuine signed runtime traffic advances the head without an owner auto-checkpoint.
// Source-only candidate. Run through the package's existing with-test-seams wrapper after a reviewed build.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { tracked } from './support/tmp.mjs';
import { createLocalOwner, createLocalDomain, openLocalOwner, openLocalRuntime, keyPairFromPrivateKey,
  signHashWith, loadOwnerKeyFile, ownerKeyPathFor, readSnapshotFiles } from '../src/index.ts';
import { KEY_CHANGE_TEST_SEAMS, HISTORY_READS } from '#test-seams';

async function fixture(t) {
  const directory = tracked(mkdtempSync(join(tmpdir(), 'it-cp-ensure-')));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  let tick = 1000;
  const config = { historyFile: join(directory, 'history.jsonl'), domain: createLocalDomain(),
    owner: 'operations', controller: 'operator', now: () => ++tick, witness: false };
  const owner = await createLocalOwner(config);
  t.after(() => owner.close());
  const session = keyPairFromPrivateKey('ed25519', 'session:key', `0x${'17'.padStart(64, '0')}`);
  await owner.createAgent({ id: 'bea' });
  await owner.admitRuntime({ session: 'session:1', agent: 'bea', epoch: 1, key: 'key:1',
    credential: session.credential, expiresAt: 1e12 });
  await owner.flush();
  const pin = JSON.parse(readFileSync(`${config.historyFile}.head`, 'utf8'));
  assert.equal(pin.attestation.head.position, owner.exportHistory().length - 1, 'connected current-key pin root');
  let refusal = 0;
  const advance = async (count) => {
    const runtime = openLocalRuntime({ ...config, session: 'session:1', signHash: signHashWith(session) });
    for (let i = 0; i < count; i += 1) {
      tick += 60_001; // Space genuine writes; keep the default six-per-minute refusal policy.
      const result = await runtime.recordRefusal({ refusalId: `refusal:${++refusal}`,
        request: { actorId: 'bea', action: 'denied', resource: `r:${refusal}`, claimedAt: config.now() } });
      assert.equal(typeof result.eventId, 'string', 'the genuine runtime event was recorded');
    }
  };
  return { directory, config, owner, advance, pin };
}
const checkpoints = (owner) => owner.exportHistory().filter(event => event.type === 'STATE_CHECKPOINT');

// Observe the real snapshot-reader entry through the existing test-only seam.
// This is a route-read control, not an allocation, peak-RSS or latency bound.
async function snapshotReadEntries(work) {
  assert.deepEqual(Reflect.ownKeys(HISTORY_READS), [], 'no capture is already installed');
  const entries = [];
  HISTORY_READS.beginEntry = metadata => { entries.push(metadata); };
  HISTORY_READS.settleEntry = () => {};
  try {
    const result = await work();
    return { result, count: entries.filter(entry => entry.entry === 'snapshot/readSnapshotBase/entry').length };
  } finally {
    delete HISTORY_READS.beginEntry;
    delete HISTORY_READS.settleEntry;
  }
}

for (const distance of [0, 1]) {
  test(`ensure skips snapshot reads without an improving reader-pin candidate, distance=${distance}`, async t => {
    const h = await fixture(t);
    if (distance !== 0) await h.advance(distance);
    h.owner.exportHistory(); // Synchronize genuine runtime traffic before observing ensure itself.
    rmSync(`${h.config.historyFile}.reader-pins`, { force: true });
    const positive = await snapshotReadEntries(() => readSnapshotFiles(h.config.historyFile));
    assert.ok(positive.result, 'the fixture has a genuine persisted snapshot view');
    assert.equal(positive.count, 1, 'the observation sees a real snapshot-reader call');
    const before = readFileSync(h.config.historyFile);
    const observed = await snapshotReadEntries(() => h.owner.ensureCheckpoint({ maxDistance: 8 }));
    assert.equal(observed.result.written, false);
    assert.equal(observed.result.distance, distance);
    assert.equal(observed.count, 0, 'an absent cache cannot justify parsing the snapshot');
    assert.deepEqual(readFileSync(h.config.historyFile), before, 'no event or signature is added');
  });
}

for (const distance of [7, 8, 9]) {
  test(`ensure boundary N=8, actual runtime distance=${distance}`, async (t) => {
    const h = await fixture(t);
    await h.advance(distance);
    const before = readFileSync(h.config.historyFile), prior = checkpoints(h.owner).length;
    const result = await h.owner.ensureCheckpoint({ maxDistance: 8 });
    assert.equal(result.written, distance > 8);
    if (distance <= 8) {
      assert.equal(result.distance, distance);
      assert.deepEqual(result.root, { position: h.pin.attestation.head.position, kind: 'PIN_ATTESTATION' });
      assert.deepEqual(readFileSync(h.config.historyFile), before, 'N-1 and N write nothing');
    } else {
      assert.equal(checkpoints(h.owner).length, prior + 1);
      assert.equal(h.owner.exportHistory().at(-1).type, 'STATE_CHECKPOINT');
      const after = readFileSync(h.config.historyFile), again = await h.owner.ensureCheckpoint({ maxDistance: 8 });
      assert.equal(again.written, false, 'repeat is idempotent');
      assert.deepEqual(readFileSync(h.config.historyFile), after, 'repeat adds no event');
    }
  });
}

test('a qualifying current-key pin needs no checkpoint and asks for no control signature', async (t) => {
  const h = await fixture(t), key = loadOwnerKeyFile(ownerKeyPathFor(h.config.historyFile));
  let calls = 0;
  const reader = openLocalOwner({ ...h.config, signer: { keyId: key.keyId, scheme: key.scheme,
    credential: key.credential, signHash: async (...args) => { calls += 1; return key.signHash(...args); } } });
  t.after(() => reader.close());
  assert.equal(checkpoints(reader).length, 0, 'no checkpoint to confuse with the usable pin');
  const before = readFileSync(h.config.historyFile), result = await reader.ensureCheckpoint();
  assert.deepEqual(result, { written: false, distance: 0, root: { position: h.pin.attestation.head.position, kind: 'PIN_ATTESTATION' } });
  assert.equal(calls, 0);
  assert.deepEqual(readFileSync(h.config.historyFile), before);
});

test('a rotated-out key checkpoint only10 events behind is not a usable root for the current key', async (t) => {
  const h = await fixture(t);
  await h.owner.checkpoint();
  const oldCheckpoint = h.owner.exportHistory().length - 1;
  KEY_CHANGE_TEST_SEAMS.skip = true;
  let rotated;
  try { rotated = await h.owner.rotateOwnerKey({ reason: 'test: ensure must follow the current key' }); }
  finally { delete KEY_CHANGE_TEST_SEAMS.skip; }
  assert.equal(rotated.checkpointEventId, undefined, 'only the rotation checkpoint is suppressed by existing test tooling');
  await h.advance(9);
  const history = h.owner.exportHistory();
  assert.equal(history.length - 1 - oldCheckpoint, 10, 'naive last-checkpoint distance is below128');
  assert.equal(checkpoints(h.owner).at(-1).id, history[oldCheckpoint].id);
  assert.equal(h.owner.ownerKeyStatus().rotationCheckpointMissing.code, 'ROTATION_CHECKPOINT_MISSING');
  const result = await h.owner.ensureCheckpoint({ maxDistance: 128 });
  assert.equal(result.written, true, 'the old-key root cannot make this a no-op');
  assert.equal(h.owner.ownerKeyStatus().rotationCheckpointMissing, undefined);
  assert.equal(checkpoints(h.owner).length, 2);
});

test('concurrent ensures: an actual asynchronous signer loses to one checkpoint, then re-evaluation is a no-op', { timeout: 20000 }, async (t) => {
  const h = await fixture(t); await h.advance(9);
  const key = loadOwnerKeyFile(ownerKeyPathFor(h.config.historyFile));
  let release, entered;
  const gate = new Promise(resolve => { release = resolve; });
  const signing = new Promise(resolve => { entered = resolve; });
  let calls = 0, gated = false, pending, rejected;
  const contender = openLocalOwner({ ...h.config, signer: { keyId: key.keyId, scheme: key.scheme, credential: key.credential,
    signHash: async (...args) => {
      calls += 1;
      if (!gated && args[1]?.purpose === 'control-authorization') { gated = true; entered(); await gate; }
      return key.signHash(...args);
    } } });
  t.after(async () => { release(); await Promise.allSettled([pending, rejected].filter(Boolean)); contender.close(); });
  pending = contender.ensureCheckpoint({ maxDistance: 8 });
  // Attach the rejection observer before releasing either signature; no unhandled background work.
  rejected = assert.rejects(pending, error => error.code === 'HISTORY_CONFLICT');
  await Promise.race([signing, new Promise((_, reject) => { const timer = setTimeout(() => reject(new Error('signature not reached')), 5000); timer.unref(); })]);
  const before = checkpoints(h.owner).length;
  const winner = await h.owner.ensureCheckpoint({ maxDistance: 8 });
  assert.equal(winner.written, true, 'the competing ensure creates the only checkpoint');
  const committed = readFileSync(h.config.historyFile);
  release(); await rejected;
  assert.equal(checkpoints(h.owner).length, before + 1, 'only the competitor appended');
  assert.deepEqual(readFileSync(h.config.historyFile), committed, 'the stale ensure appended nothing');
  const signed = calls, retry = await contender.ensureCheckpoint({ maxDistance: 8 });
  assert.equal(retry.written, false, 'a fresh CLI retry would make this decision');
  assert.equal(calls, signed, 're-evaluation needs no new control signature');
  assert.deepEqual(readFileSync(h.config.historyFile), committed);
});

// Source02 F1: use the existing genuine reader-pin producers/fixtures, never an invented trusted cache root.
const { twoReaders, O1, O2, X1, S, attestBase, plant } = await import('./helpers/reader-pins-fixture.mjs');
const { cosignReaderPin } = await import('../src/reader-pins-cosign.ts');
const { readReaderPins, readerPinsPathFor } = await import('../src/reader-pins.ts');
function countedReader(pair) {
  const base = S(pair); let controls = 0;
  return { signer: { keyId: base.keyId, scheme: base.scheme, credential: base.credential,
    signHash: async (hash, context) => { if (context?.purpose === 'control-authorization') controls += 1; return base.signHash(hash, context); } },
    controls: () => controls };
}

test('validReaderPin/headA: genuine reader B root newer than A checkpoint is an ensure no-op', async (t) => {
  const h = await twoReaders(t);
  const headA = readFileSync(`${h.historyFile}.head`), canonical = JSON.parse(headA);
  assert.equal(canonical.attestation.keyId, O1.keyId);
  const signed = await cosignReaderPin({ historyFile: h.historyFile, signer: S(O2), position: canonical.position });
  assert.deepEqual(readFileSync(`${h.historyFile}.head`), headA, 'cosign does not replace the canonical A pin');
  const counted = countedReader(O2), reader = openLocalOwner({ ...h.config, signer: counted.signer });
  t.after(() => reader.close());
  const prior = checkpoints(reader), history = readFileSync(h.historyFile);
  assert.ok(prior.length > 0, 'the fixture has a genuine A-signed checkpoint');
  assert.ok(prior.every(event => event.data.head.position < signed.position), 'B cached root is newer than every canonical checkpoint root');
  const result = await reader.ensureCheckpoint({ maxDistance: 128 });
  assert.deepEqual(result, { written: false, distance: canonical.position - signed.position,
    root: { position: signed.position, kind: 'READER_PIN' } });
  assert.equal(counted.controls(), 0, 'no new control signature for a usable recent B root');
  assert.deepEqual(readFileSync(h.historyFile), history, 'no appended event');
  assert.deepEqual(readFileSync(`${h.historyFile}.head`), headA, 'the A pin remains canonical');
});

test('invalidReaderPin/headA: a structurally valid B cache entry with another key signature cannot suppress ensure', async (t) => {
  const h = await twoReaders(t), forged = attestBase(h.historyFile, X1);
  plant(h.historyFile, { ...forged, attestation: { ...forged.attestation, keyId: O2.keyId } });
  const reader = openLocalOwner({ ...h.config, signer: S(O2) }); t.after(() => reader.close());
  const before = checkpoints(reader).length;
  const result = await reader.ensureCheckpoint({ maxDistance: 128 });
  assert.equal(result.written, true, 'a cache-shaped invalid signature is not a root');
  assert.equal(checkpoints(reader).length, before + 1);
});

test('oldKeyReaderPin: a genuine retired-key cache root within128 does not suppress the current-key checkpoint', async (t) => {
  const h = await fixture(t), oldKey = loadOwnerKeyFile(ownerKeyPathFor(h.config.historyFile));
  const beforeRotation = h.owner.exportHistory().length - 1;
  const cached = await cosignReaderPin({ historyFile: h.config.historyFile, signer: oldKey, position: beforeRotation });
  KEY_CHANGE_TEST_SEAMS.skip = true;
  let rotated;
  try { rotated = await h.owner.rotateOwnerKey({ reason: 'test: cached root belongs to retired key' }); }
  finally { delete KEY_CHANGE_TEST_SEAMS.skip; }
  assert.equal(rotated.checkpointEventId, undefined);
  const currentKey = loadOwnerKeyFile(ownerKeyPathFor(h.config.historyFile));
  assert.notEqual(currentKey.keyId, oldKey.keyId);
  const history = h.owner.exportHistory(), cache = readReaderPins(readerPinsPathFor(h.config.historyFile), cached.historyId);
  assert.equal(cache.status, 'OK');
  assert.ok(cache.entries.some(entry => entry.keyId === oldKey.keyId && entry.head.position === cached.position), 'the genuine old-key entry is still present');
  assert.ok(history.length - 1 - cached.position <= 128, 'distance alone would admit the old cache root');
  const files = readSnapshotFiles(h.config.historyFile);
  assert.ok(files !== undefined && files.base.position <= cached.position &&
    (files.journal.at(-1)?.position ?? files.base.position) >= cached.position, 'the cache root is inside the actual snapshot range, so age/range cannot explain ineligibility');
  const before = checkpoints(h.owner).length, result = await h.owner.ensureCheckpoint({ maxDistance: 128 });
  assert.equal(result.written, true, 'the reading key must remain the root signer');
  assert.equal(checkpoints(h.owner).length, before + 1);
});
