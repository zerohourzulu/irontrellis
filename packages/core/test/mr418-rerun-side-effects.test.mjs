// MR-418: the MR-413 rerun (writer-wait renewOnceAfterEntryExpiry, execution.ts gatewaySharedCoreForStore queuedRecording, sites
// 4 and 5) makes the whole recording again after a store entry was refused WITNESS_UNAVAILABLE NOT_CHECKED. Two side effects
// the first attempt made before that refusal must not change what the rerun does:
//  (a) refusal-counts flushRateCounts takes this process's running batch out of memory at its start; a NOT_CHECKED inside its
//      locked tenure (at the history read of step 2, after step 1 adopted a dead process's claim) must put it back, so the
//      rerun counts it (once);
//  (b) session-writes recordRefusal with the process limiter takes its token before signing; a NOT_CHECKED at the post-sign
//      read or the append's entry must give it back, so the rerun does not take a second one (RATE_LIMITED with one left).
// And the pin: a NOT_CHECKED raised AFTER the append (the steps settleAfterAppend runs once the bytes are down) never reaches
// the helper as NOT_CHECKED, so the recording is never made again.
// The stall is the MR-413 one (h2-shared-witness-staged.test.mjs, mr413-entry-expiry-relay.test.mjs): the seam's witness
// clocks move 1001 ms at a named store entry (HISTORY_READS.beginEntry), so the entry's pooled prefix check finds the view
// expired and re-arms the requireOnOpen gate; its first read is refused NOT_CHECKED.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, readdirSync, writeFileSync, existsSync } from 'node:fs';
import { hostname, tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { tracked } from './support/tmp.mjs';
import { startFakeWitness } from './helpers/fake-witness.mjs';
import { setH2AwaitHook, HISTORY_READS, POST_APPEND_TEST_SEAMS } from '#test-seams';
import * as SEAMS from '#test-seams';
import * as core from '../src/index.ts';
import { openGatewaySharedCore } from '../src/store.ts';
import { WitnessSession } from '../src/witness-session.ts';
import { generateKeyPair, signHashWith } from '../src/crypto/suites.ts';
import { noteRateLimited, rateCountPendingPathFor, runningRateCount, RATE_COUNT_PENDING_VERSION } from '../src/refusal-counts.ts';
import { isWitnessNotChecked } from '../src/writer-wait.ts';
import { IronTrellisError } from '../src/input.ts';

const RECORD = 'execution/gatewaySharedCoreForStore/queuedRecording/work:1', POOLED = 'store/#checkPooledPrefix/entry';
const HELPER_RENEWAL = /renewOnceAfterEntryExpiry/;

// The witness clocks (copied from h2-shared-witness-staged.test.mjs witnessClock): real time, standing still inside a witness
// check; from hold() on they move only by pass(), so the planned stall is the only expiry.
function witnessClock(t) {
  let monoOffset = 0, wallOffset = 0, frozen, depth = 0, held = false;
  const clock = {
    mono: () => frozen !== undefined ? frozen.mono : performance.now() + monoOffset,
    wall: () => frozen !== undefined ? frozen.wall : Date.now() + wallOffset,
    pass(ms) { if (frozen !== undefined) { frozen.mono += ms; frozen.wall += ms; } else { monoOffset += ms; wallOffset += ms; } },
    hold() { if (!held) { held = true; frozen ??= { mono: clock.mono(), wall: clock.wall() }; } },
  };
  SEAMS.setWitnessClockForTests({ mono: clock.mono, wall: clock.wall, learned() {} });
  const original = WitnessSession.prototype.check;
  WitnessSession.prototype.check = async function (...args) {
    if (depth++ === 0 && !held) frozen = { mono: clock.mono(), wall: clock.wall() };
    try { return await original.apply(this, args); }
    finally { if (--depth === 0 && !held) { monoOffset = frozen.mono - performance.now(); wallOffset = frozen.wall - Date.now(); frozen = undefined; } }
  };
  t.after(() => { WitnessSession.prototype.check = original; SEAMS.setWitnessClockForTests(undefined); });
  return clock;
}

/**
 * The planned stalls (after entryStalls in the two MR-413 test files). plan: [{ after, then?, at, inside? }]: once an await
 * starting with 'after' was seen (or s.arm(after) was called: 'sign' = the session's signer returned), and then the entry
 * 'then' when given, the stall lands at the next store entry 'at' (whose stack matches 'inside' when given). s.renews counts
 * the witness renewals made by the helper (renewOnceAfterEntryExpiry on the stack: the await hook runs synchronously in it),
 * with or without a stall.
 */
function entryStalls(t, clock, plan) {
  const s = { stalls: 0, primed: false, armed: false, renews: 0, trace: [], on: true };
  clock.hold();
  t.after(() => { delete HISTORY_READS.beginEntry; setH2AwaitHook(undefined); });
  assert.deepEqual(Reflect.ownKeys(HISTORY_READS), [], 'no other beginEntry hook is installed');
  s.arm = what => {
    const next = plan[s.stalls];
    if (next !== undefined && next.after !== undefined && what.startsWith(next.after)) { s.primed = true; s.armed = next.then === undefined; s.trace.push('<<primed ' + what + '>>'); }
  };
  Object.defineProperty(HISTORY_READS, 'beginEntry', { configurable: true, enumerable: true, value(m) {
    if (!s.on) return undefined;
    const stack = new Error().stack ?? '';
    if (s.trace.length < 400 && !/#syncFile|#tailIntact|readRange|witnessState\//.test(m.entry)) s.trace.push(m.entry + (/\bcounted\b/.test(stack) ? '[counted]' : ''));
    const next = plan[s.stalls];
    if (next !== undefined && s.armed && m.entry === next.at && (next.inside === undefined || next.inside.test(stack))) {
      s.stalls += 1; s.primed = false; s.armed = false; clock.pass(1001); s.trace.push('<<stall ' + s.stalls + '>>');
    } else if (next !== undefined && s.primed && !s.armed && next.then === m.entry) s.armed = true;
    return undefined; } });
  s.hook = name => {
    if (!s.on) return;
    s.trace.push('await:' + name);
    s.arm(name);
    if (name === 'witness/renew-read' && HELPER_RENEWAL.test(new Error().stack ?? '')) s.renews += 1;
  };
  setH2AwaitHook(name => { s.hook(name); return undefined; });
  s.stop = () => { s.on = false; delete HISTORY_READS.beginEntry; setH2AwaitHook(undefined); };
  return s;
}

// The shared core (openGatewaySharedCore) on a history with one witness and requireOnOpen, as in the h2 setup: bea, session:1,
// a read grant on incident:42 (so a write or delete of it is refused). The session's signer is counted and can arm a stall.
async function setup(t, refusalPolicy) {
  const directory = tracked(mkdtempSync(join(tmpdir(), 'mr418-rerun-')));
  const witness = await startFakeWitness({ name: 'mr418-rerun', seed: 41801 });
  t.after(() => witness.close());
  const policy = { witnesses: [{ url: witness.url, verifierKey: witness.verifierKey }], quorum: 1, mode: 'sync', maxUnwitnessedEvents: 1000, requireOnOpen: true, cacheMs: 0 };
  const config = { historyFile: join(directory, 'history.jsonl'), domain: core.createLocalDomain(), owner: 'operations', controller: 'operator', now: () => 100 };
  const owner = await core.createLocalAttemptOwner({ ...config, witness: policy });
  t.after(() => owner.close());
  await owner.createAgent({ id: 'bea' }); await owner.createRole({ id: 'reviewer' });
  await owner.appoint({ agent: 'bea', role: 'reviewer', tenure: 'shift:1', number: 1 });
  const pair = generateKeyPair('ed25519', 'mr418-rerun-session');
  await owner.admitRuntime({ session: 'session:1', agent: 'bea', epoch: 1, key: 'key:1', credential: pair.credential, expiresAt: 10000 });
  await owner.grant({ id: 'read', to: 'bea', actions: ['read'], resources: ['incident:42'], expiresAt: 9000 });
  await owner.flush();
  const sign = signHashWith(pair), signs = { count: 0, onSign: undefined };
  const shared = await openGatewaySharedCore({ ...config, session: 'session:1', ...(refusalPolicy === undefined ? {} : { refusalPolicy }),
    async signHash(hash) { signs.count += 1; const signature = await sign(hash); signs.onSign?.(); return signature; } });
  t.after(() => shared.close().catch(() => {}));
  await shared.prepareWitness();
  const events = type => owner.exportHistory().filter(event => event.type === type);
  return { directory, owner, shared, signs, events, h: config.historyFile };
}
const denied = (action, refusalId) => ({ ...(refusalId === undefined ? {} : { refusalId }), request: { actorId: 'bea', action, resource: 'incident:42', claimedAt: 100 } });

// ---------------------------------------------------------------- (a) flushRateCounts: the own running batch is put back

test('MR-418 (a) a flush refused NOT_CHECKED at its locked read (after a dead claim was adopted) is made again once and counts the own batch and the adopted one exactly once', { timeout: 60000 }, async t => {
  const clock = witnessClock(t);
  const f = await setup(t);
  const pending = rateCountPendingPathFor(f.h), claimPrefix = basename(pending) + '.claimed.';
  // The own running batch: one refusal turned away by A-23 in this process.
  noteRateLimited(f.h, 'bea', 100);
  assert.equal(runningRateCount(f.h, 'bea'), 1);
  // A claim of a dead process on this host (a pid that has exited), holding one batch.
  const dead = spawnSync(process.execPath, ['-e', '']).pid, orphanId = 'ratelimit:' + 'ab'.repeat(16);
  writeFileSync(join(f.directory, claimPrefix + hostname() + '.' + dead + '.deadbeef'),
    JSON.stringify({ version: RATE_COUNT_PENDING_VERSION, actorId: 'bea', batchId: orphanId, count: 4, firstAttemptAt: 50, lastAttemptAt: 60, merged: false, saturated: false }) + '\n', { mode: 0o600 });
  // The stall: the locked tenure's entry inside flushRateCounts (rateCountLocked's withExclusiveWriter). Step 1 (the adoption)
  // runs on files only; step 2's access.counted read is the tenure's first history read and is refused NOT_CHECKED.
  const s = entryStalls(t, clock, [{ after: RECORD, at: POOLED, inside: /flushRateCounts \(.*refusal-counts/ }]);
  let out, error;
  try { out = await f.shared.recording().actor.flushRateCounts('bea'); } catch (caught) { error = caught; }
  s.stop();
  const counts = f.events('REFUSALS_RATE_LIMITED'), counted = counts.flatMap(event => event.data.batches.map(b => b.batchId));
  const pendingIds = existsSync(pending) ? readFileSync(pending, 'utf8').split('\n').filter(Boolean).map(line => JSON.parse(line)).filter(b => Object.hasOwn(b, 'actorId')).map(b => b.batchId) : [];
  const claims = readdirSync(f.directory).filter(name => name.startsWith(claimPrefix) && !name.endsWith('.tmp'));
  const written = out?.written ?? [], own = written.find(b => b.batchId !== orphanId);
  console.log(JSON.stringify({ mr418: 'a', stalls: s.stalls, renews: s.renews, out, error: error && { code: error.code, reason: error.detail?.reason }, counted, pendingIds, claims, running: runningRateCount(f.h, 'bea'), trace: s.trace }));
  assert.equal(s.stalls, 1, 'the planned stall landed at the locked tenure of the flush');
  assert.ok(s.trace.indexOf('<<stall 1>>') < s.trace.indexOf('store/state/entry[counted]'), 'the counted read came after the stall');
  assert.equal(error, undefined, String(error?.stack ?? error));
  assert.equal(s.renews, 1, 'exactly one renewal by the helper: the first attempt was refused NOT_CHECKED and made again once');
  assert.equal(counts.length, 1, 'exactly one rate-count statement');
  assert.equal(counted.filter(id => id === orphanId).length, 1, "the dead process's adopted batch is counted exactly once");
  const ownCounted = counted.filter(id => id !== orphanId);
  assert.equal(ownCounted.length, 1, 'the own running batch is counted exactly once (MR-418 (a): it was taken out of memory by the refused first attempt and must be put back): counted ' + JSON.stringify(counted));
  assert.equal(own?.count, 1, 'the own batch carries its one rate-limited refusal');
  assert.deepEqual(written.map(b => b.batchId).sort(), [...counted].sort(), 'the flush answers the batches it counted');
  for (const id of counted) assert.equal(pendingIds.includes(id), false, 'a counted batch is no longer pending, so it cannot be counted twice: ' + id);
  assert.deepEqual(claims, [], 'no claim left: the dead claim was adopted, the own claim settled');
  assert.equal(runningRateCount(f.h, 'bea'), 0, 'nothing is left in memory to be counted again by a later flush');
});

// ---------------------------------------------------------------- (b) recordRefusal: the process limiter's token is given back

for (const [where, plan] of [
  // The first pooled entry after the signature: the post-sign read (unchangedSince), after recordingSign's renewal.
  ['the post-sign read', [{ after: 'sign', at: POOLED }]],
  // The append's own entry (appendEvent, after requireFormat2's readOnlyReason).
  ["the append's entry", [{ after: 'sign', then: 'store/readOnlyReason/entry', at: POOLED }]],
]) {
  test(`MR-418 (b) with one token left, a refusal whose write is refused NOT_CHECKED at ${where} is made again once and recorded, not RATE_LIMITED`, { timeout: 60000 }, async t => {
    const clock = witnessClock(t);
    // maxPerMinute 1 and a clock that stands still: the bucket holds exactly one token, and none comes back by time.
    const f = await setup(t, { coalesceMs: 0, maxPerMinute: 1, recordBudgetMs: 5000 });
    const before = f.events('REQUEST_REFUSED').length;
    const s = entryStalls(t, clock, plan);
    f.signs.count = 0; f.signs.onSign = () => s.arm('sign');
    let out, error;
    try { out = await f.shared.recording().actor.recordRefusal(denied('write', 'refusal:mr418-b')); } catch (caught) { error = caught; }
    s.stop(); f.signs.onSign = undefined;
    const added = f.events('REQUEST_REFUSED').slice(before);
    console.log(JSON.stringify({ mr418: 'b', where, stalls: s.stalls, renews: s.renews, signs: f.signs.count, out, error: error && { code: error.code, reason: error.detail?.reason }, added: added.map(event => event.data.refusalId), trace: s.trace }));
    assert.equal(s.stalls, 1, 'the planned stall landed after the signature');
    assert.equal(error, undefined, String(error?.stack ?? error));
    assert.notEqual(out?.reason, 'RATE_LIMITED', 'not RATE_LIMITED: the refused first attempt took the only token and must give it back (MR-418 (b)), so the rerun takes it again: ' + JSON.stringify(out));
    assert.equal(typeof out?.eventId, 'string', 'the refusal is recorded: ' + JSON.stringify(out));
    assert.deepEqual(added.map(event => event.id), [out.eventId], 'exactly one REQUEST_REFUSED statement, the one answered');
    assert.equal(added[0].data.refusalId, 'refusal:mr418-b');
    assert.equal(f.signs.count, 2, 'signed twice: the first signature was never appended (its write was refused), the rerun signed again');
    assert.equal(s.renews, 1, 'exactly one renewal by the helper');
    assert.equal(runningRateCount(f.h, 'bea'), 0, 'no rate-limited refusal was counted: the refusal was recorded');
    // The contrast: the one token is now spent by the recorded refusal, so the limiter is live and a second one is turned away.
    const next = await f.shared.recording().actor.recordRefusal(denied('delete', 'refusal:mr418-b-next'));
    assert.equal(next.reason, 'RATE_LIMITED', 'the next refusal finds no token: one recorded refusal took exactly one: ' + JSON.stringify(next));
  });
}

// ---------------------------------------------------------------- MR-426 L4 (pin): an attempt that ends unrecorded takes no token
// The token return is kept whether or not a rerun follows (one recorded refusal, one token). Here the rerun meets a second
// expiry, so the refusal ends unrecorded (NOT_CHECKED, after the operation's one renewal): it took no token, so the next
// refusal is recorded, and the one after that finds the bucket empty.
test('MR-426 L4 (pin): with one token left, a refusal refused NOT_CHECKED again after its one renewal ends unrecorded and takes no token; the next refusal is recorded, the one after it RATE_LIMITED', { timeout: 60000 }, async t => {
  const clock = witnessClock(t);
  const f = await setup(t, { coalesceMs: 0, maxPerMinute: 1, recordBudgetMs: 5000 });
  const before = f.events('REQUEST_REFUSED').length;
  const s = entryStalls(t, clock, [{ after: 'sign', at: POOLED }, { after: 'witness/renew-read', at: POOLED }]);
  f.signs.count = 0; f.signs.onSign = () => s.arm('sign');
  let out, error;
  try { out = await f.shared.recording().actor.recordRefusal(denied('write', 'refusal:mr426-l4')); } catch (caught) { error = caught; }
  s.stop(); f.signs.onSign = undefined;
  const added = f.events('REQUEST_REFUSED').slice(before);
  console.log(JSON.stringify({ mr426: 'L4', stalls: s.stalls, renews: s.renews, signs: f.signs.count, out, error: error && { code: error.code, reason: error.detail?.reason }, added: added.map(event => event.data.refusalId), trace: s.trace }));
  assert.equal(s.stalls, 2, 'both planned stalls landed: after the signature, then after the one renewal');
  assert.equal(out, undefined, JSON.stringify(out));
  assert.equal(error?.code, 'WITNESS_UNAVAILABLE', String(error?.stack ?? error)); assert.equal(error?.detail?.reason, 'NOT_CHECKED');
  assert.equal(s.renews, 1, 'one renewal by the helper, then the second expiry keeps the refusal');
  assert.deepEqual(added, [], 'the refusal ended unrecorded');
  const next = await f.shared.recording().actor.recordRefusal(denied('delete', 'refusal:mr426-l4-next'));
  assert.equal(typeof next.eventId, 'string', 'recorded, not RATE_LIMITED: the unrecorded attempt gave its token back: ' + JSON.stringify(next));
  const third = await f.shared.recording().actor.recordRefusal(denied('write', 'refusal:mr426-l4-third'));
  assert.equal(third.reason, 'RATE_LIMITED', 'the one recorded refusal took the one token: ' + JSON.stringify(third));
});

// ---------------------------------------------------------------- the pin: a NOT_CHECKED after the append is never rerun

// The forced NOT_CHECKED (POST_APPEND_TEST_SEAMS, owner.ts settleAfterAppend) is raised once the REQUEST_REFUSED bytes are
// down: at the witness delivery it is a benign pending delivery on the result (WITNESS_DELIVERY_PENDING); at the owner
// attestation it is a severe finding (COMMITTED_WITH_FINDING). Neither reaches the helper as NOT_CHECKED, so the recording is
// not made again: no renewal, one statement. coalesceMs 0 and no refusalId: a rerun would append a second statement.
const notChecked = () => new IronTrellisError('WITNESS_UNAVAILABLE', false, 'synthetic: the witness read expired after the append', { reason: 'NOT_CHECKED' });
for (const step of ['witness', 'attestation']) {
  test(`MR-418 pin: a NOT_CHECKED raised after the append (the post-append ${step} step) is never rerun: one statement, ${step === 'witness' ? 'WITNESS_DELIVERY_PENDING' : 'COMMITTED_WITH_FINDING'}, no renewal`, { timeout: 60000 }, async t => {
    const clock = witnessClock(t);
    const f = await setup(t, { coalesceMs: 0, maxPerMinute: 6, recordBudgetMs: 5000 });
    t.after(() => { delete POST_APPEND_TEST_SEAMS.witness; delete POST_APPEND_TEST_SEAMS.attestation; });
    const before = f.events('REQUEST_REFUSED').length;
    const s = entryStalls(t, clock, []);
    const fired = [];
    POST_APPEND_TEST_SEAMS[step] = committed => { if (fired.length === 0) { fired.push(committed.eventId); throw notChecked(); } };
    let out, error;
    try { out = await f.shared.recording().actor.recordRefusal(denied('write')); } catch (caught) { error = caught; }
    s.stop(); delete POST_APPEND_TEST_SEAMS[step];
    const added = f.events('REQUEST_REFUSED').slice(before);
    console.log(JSON.stringify({ mr418: 'pin', step, renews: s.renews, signs: f.signs.count, fired, out, error: error && { code: error.code, reason: error.detail?.reason, eventId: error.detail?.eventId }, added: added.map(event => event.id) }));
    assert.equal(fired.length, 1, 'the NOT_CHECKED was raised, once');
    assert.equal(isWitnessNotChecked(notChecked()), true, 'the raised error has the shape of the refusal the helper renews for');
    assert.equal(added.length, 1, 'exactly one REQUEST_REFUSED statement: the recording was not made again after its append');
    assert.equal(fired[0], added[0].id, 'raised after the append of that statement');
    if (step === 'witness') {
      assert.equal(error, undefined, String(error?.stack ?? error));
      assert.equal(out?.eventId, added[0].id);
      assert.equal(out?.witness?.code, 'WITNESS_DELIVERY_PENDING', JSON.stringify(out));
      assert.equal(out.witness.reason, 'WITNESS_UNAVAILABLE:NOT_CHECKED');
      assert.equal(isWitnessNotChecked(out), false, 'the pending result is not a NOT_CHECKED refusal, so it is never renewed for');
    } else {
      assert.equal(out, undefined, JSON.stringify(out));
      assert.equal(error?.code, 'COMMITTED_WITH_FINDING', String(error?.stack ?? error));
      assert.equal(isWitnessNotChecked(error), false, 'COMMITTED_WITH_FINDING is not a NOT_CHECKED refusal, so it is never renewed for');
    }
    assert.equal(s.renews, 0, 'the helper never renewed: nothing after an append is made again');
    assert.equal(f.signs.count, 1, 'signed once: the recording was not made again');
  });
}
