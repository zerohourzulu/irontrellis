// MR-430 group A (Fable review of 1183d385), L-1 and L-2: the reruns that execution.ts makes after the operation's one witness
// renewal (writer-wait renewOnceAfterEntryExpiry), outside the coordinator, and the store-origin mark of the relay append.
//  L-1: the rerun at sites 4 and 5 (queuedRecording), 6 (relayStep) and 7 (withPackState) was not checked against the
//       operation's 5 s deadline: session-writes read no budget, and withPackState lent the state again whenever the renewal
//       had returned in time. Now the rerun's append is checked under the writer lock immediately before it (session-writes,
//       writer-wait rerunWithinBudget), and the query made again lends the state only within the deadline; past it, nothing is
//       written or lent and the answer is the refusal the rerun was made for (WITNESS_UNAVAILABLE NOT_CHECKED).
//  L-2: session-writes marked whatever the relay append threw as the store's own refusal, including an error the host's check
//       threw from inside the append's locked step; only the relayHostCheck wrapper kept a host's look-alike from being renewed
//       for. Now an error the host's check threw is never marked, whatever its shape.
// The stall is the MR-413 one (mr413-entry-expiry-relay.test.mjs, mr418-rerun-side-effects.test.mjs): the seam's witness clocks
// move 1001 ms at a named store entry, so that entry's first read is refused NOT_CHECKED; from hold() on the witness clocks move
// only by that stall, so the real time a test spends past the deadline expires nothing on its own.
import test from 'node:test';
import assert from 'node:assert/strict';
import * as SEAMS from '#test-seams';
import { HISTORY_READS, setH2AwaitHook } from '#test-seams';
import { createRelayFixture, hooksWith } from './support/relay-fixture.mjs';
import { startFakeWitness } from './helpers/fake-witness.mjs';
import { WitnessSession } from '../src/witness-session.ts';
import { configuration } from '../src/owner.ts';
import { openHistoryStore } from '../src/store.ts';
import { relayWrites } from '../src/session-writes.ts';
import { withCompleteValidation } from '../src/h2-boundaries.ts';
import { IronTrellisError } from '../src/input.ts';
import { isStoreWitnessNotChecked, isWitnessNotChecked, raisedByStore } from '../src/writer-wait.ts';

const HELPER_RENEWAL = /renewOnceAfterEntryExpiry/;
const RECORD = 'execution/gatewaySharedCoreForStore/queuedRecording/work:1', STEP = 'execution/gatewaySharedCoreForStore/relayStep/work:1', POOLED = 'store/#checkPooledPrefix/entry';
/** Past the operation's 5 s writer deadline, counted from a moment after the renewal (so after the budget's start), with a margin. */
const PAST_DEADLINE_MS = 5_600;
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
function spinFor(ms) { const end = performance.now() + ms; while (performance.now() < end) { /* a synchronous stall: slow I/O, GC, a descheduled VM */ } }

// The witness clocks (as in mr418-rerun-side-effects.test.mjs): real time, standing still inside a witness check; from hold() on
// they move only by pass().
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
 * One planned stall: once an await starting with `after` was seen (or s.arm(after) was called; 'sign' = the connector's signer
 * returned), the next store entry `at` moves the witness clocks 1001 ms. s.renewed is set when the helper's renewal is made
 * (renewOnceAfterEntryExpiry on the stack: the await hook runs synchronously inside it). onAwait(name) may return a promise
 * that the named await then waits for; onEntry(entry) runs at each store entry.
 */
function entryStalls(t, clock, { after, at, onAwait, onEntry }) {
  const s = { stalls: 0, armed: after === null, renews: 0, renewed: false, trace: [], on: true };
  clock.hold();
  t.after(() => { delete HISTORY_READS.beginEntry; setH2AwaitHook(undefined); });
  assert.deepEqual(Reflect.ownKeys(HISTORY_READS), [], 'no other beginEntry hook is installed');
  s.arm = what => { if (s.stalls === 0 && after !== null && what.startsWith(after)) s.armed = true; };
  Object.defineProperty(HISTORY_READS, 'beginEntry', { configurable: true, enumerable: true, value(m) {
    if (!s.on) return undefined;
    if (s.trace.length < 300 && !/#syncFile|#tailIntact|readRange|witnessState\//.test(m.entry)) s.trace.push(m.entry);
    if (s.armed && s.stalls === 0 && m.entry === at) { s.stalls += 1; s.armed = false; clock.pass(1001); s.trace.push('<<stall>>'); return undefined; }
    onEntry?.(m.entry, s);
    return undefined; } });
  setH2AwaitHook(name => {
    if (!s.on) return undefined;
    s.trace.push('await:' + name);
    s.arm(name);
    if (name === 'witness/renew-read' && HELPER_RENEWAL.test(new Error().stack ?? '')) { s.renews += 1; s.renewed = true; }
    return onAwait?.(name, s);
  });
  s.stop = () => { s.on = false; delete HISTORY_READS.beginEntry; setH2AwaitHook(undefined); };
  return s;
}
async function fixture(t, name) {
  const witness = await startFakeWitness({ name, seed: 43001 });
  t.after(() => witness.close());
  const policy = { witnesses: [{ url: witness.url, verifierKey: witness.verifierKey }], quorum: 1, mode: 'sync', maxUnwitnessedEvents: 1000, requireOnOpen: true, cacheMs: 0 };
  const signs = { count: 0, onSign: undefined };
  const f = await createRelayFixture(t, { witness: policy, async connectorSignHash(hash, sign) { signs.count += 1; const signature = await sign(hash); signs.onSign?.(); return signature; } });
  return { f, signs };
}
const rowKind = event => event.data.kind ?? event.type;

// ---------------------------------------------------------------- L-1: sites 4 and 5 (queuedRecording)
// The rerun (the second pass of the recording's named await) is held until it is past the deadline of the budget its renewal was
// taken from; its append is then not made. Red at e26674cd: the rerun read no budget and appended the row after the deadline.
for (const [site, after] of [['site 4 (the recording entry)', RECORD], ['site 5 (the entry after the signature)', 'sign']]) {
  test(`MR-430 L-1 ${site}: a recording rerun after the renewal that reaches its append past the 5 s deadline writes nothing; the answer is the refusal it was made for (NOT_CHECKED)`, { timeout: 60000 }, async t => {
    const clock = witnessClock(t);
    const { f, signs } = await fixture(t, 'mr430-a-l1-' + (after === RECORD ? 'site4' : 'site5'));
    const queued = await f.seedOverdue('mr430-a-l1');
    const shared = await f.openShared();
    t.after(() => shared.close().catch(() => {}));
    const before = f.rows(queued.intentId).length;
    let held = false;
    const s = entryStalls(t, clock, { after, at: POOLED,
      onAwait: (name, st) => { if (name === RECORD && st.renewed && !held) { held = true; return sleep(PAST_DEADLINE_MS); } return undefined; } });
    signs.count = 0; signs.onSign = () => s.arm('sign');
    let out, error;
    try { out = await shared.recording().connector.recordRelayExpired({ intentId: queued.intentId }); } catch (caught) { error = caught; }
    s.stop(); signs.onSign = undefined;
    const added = f.rows(queued.intentId).slice(before);
    console.log(JSON.stringify({ mr430: 'L-1', site, stalls: s.stalls, renews: s.renews, held, signs: signs.count, out: out?.eventId, error: error && { code: error.code, reason: error.detail?.reason }, added: added.map(({ event }) => rowKind(event)), trace: s.trace.slice(-40) }));
    assert.equal(s.stalls, 1, 'the planned stall landed');
    assert.equal(s.renews, 1, 'renewed once, in time');
    assert.equal(held, true, 'the rerun was held past the deadline');
    assert.equal(out, undefined, 'no row is answered past the deadline: ' + JSON.stringify(out));
    assert.equal(error?.code, 'WITNESS_UNAVAILABLE', String(error?.stack ?? error)); assert.equal(error?.detail?.reason, 'NOT_CHECKED');
    assert.deepEqual(added, [], 'nothing written: the rerun\'s append past the deadline is not made');
  });
}

// ---------------------------------------------------------------- L-1: site 6 (relayStep, inside a run)
test('MR-430 L-1 site 6 (relayStep): a step rerun after the renewal that reaches its append past the run\'s 5 s deadline writes nothing; the step is refused NOT_CHECKED', { timeout: 60000 }, async t => {
  const clock = witnessClock(t);
  const { f } = await fixture(t, 'mr430-a-l1-site6');
  const shared = await f.openShared();
  t.after(() => shared.close().catch(() => {}));
  const op = f.operation('mr430-a-l1-step');
  let s, stepError, stepped, held = false;
  const r = await shared.run(op, f.adapter(), hooksWith(async (_c, relay) => {
    s = entryStalls(t, clock, { after: STEP, at: POOLED,
      onAwait: (name, st) => { if (name === STEP && st.renewed && !held) { held = true; return sleep(PAST_DEADLINE_MS); } return undefined; } });
    try { stepped = await relay.recordRelayIntent(f.intentInput(op.intentId)); } catch (caught) { stepError = caught; }
    s.stop();
    return { status: 'NOT_DISPATCHED', reason: 'MR430_STEP' };
  }));
  const intents = f.rows(op.intentId).filter(({ event }) => rowKind(event) === 'RELAY_INTENT_RECORDED');
  console.log(JSON.stringify({ mr430: 'L-1 site 6', stalls: s?.stalls, renews: s?.renews, held, run: r.invocation?.status ?? r.status, stepped: stepped?.eventId, stepError: stepError && { code: stepError.code, reason: stepError.detail?.reason }, intents: intents.length, trace: s?.trace.slice(-40) }));
  assert.equal(s.stalls, 1, 'the planned stall landed');
  assert.equal(s.renews, 1, 'renewed once, in time');
  assert.equal(held, true, 'the step rerun was held past the deadline');
  assert.equal(stepped, undefined, 'no step is answered past the deadline: ' + JSON.stringify(stepped));
  assert.equal(stepError?.code, 'WITNESS_UNAVAILABLE', String(stepError?.stack ?? stepError)); assert.equal(stepError?.detail?.reason, 'NOT_CHECKED');
  assert.equal(intents.length, 0, 'nothing written: the step rerun\'s append past the deadline is not made');
});

// ---------------------------------------------------------------- L-1: site 7 (withPackState)
// The query made again after the renewal meets a synchronous stall (a descheduled VM) that takes it past the deadline before the
// state is lent: `work` is not called. Red at e26674cd: the state was lent to `work` after the deadline.
test('MR-430 L-1 site 7 (withPackState): a query made again after the renewal that is past the 5 s deadline before the state is lent does not call work; refused NOT_CHECKED', { timeout: 60000 }, async t => {
  const clock = witnessClock(t);
  const { f } = await fixture(t, 'mr430-a-l1-site7');
  const shared = await f.openShared();
  t.after(() => shared.close().catch(() => {}));
  let calls = 0, spun = false;
  const s = entryStalls(t, clock, { after: null, at: POOLED,
    // At the query made again (its pooled prefix check), not inside the renewal's own store entries: a stall there would only
    // make the renewal finish past the deadline, which the helper already refuses.
    onEntry: (entry, st) => { if (st.renewed && !spun && entry === POOLED) { spun = true; spinFor(PAST_DEADLINE_MS); } } });
  let out, error;
  try { out = await shared.withPackState((state) => { calls += 1; return state.head.position; }); } catch (caught) { error = caught; }
  s.stop();
  console.log(JSON.stringify({ mr430: 'L-1 site 7', stalls: s.stalls, renews: s.renews, spun, out, calls, error: error && { code: error.code, reason: error.detail?.reason }, trace: s.trace.slice(-40) }));
  assert.equal(s.stalls, 1, 'the planned stall landed');
  assert.equal(s.renews, 1, 'renewed once, in time');
  assert.equal(spun, true, 'the query made again was stalled past the deadline');
  assert.equal(calls, 0, 'work never ran: the state is not lent past the deadline');
  assert.equal(out, undefined, JSON.stringify(out));
  assert.equal(error?.code, 'WITNESS_UNAVAILABLE', String(error?.stack ?? error)); assert.equal(error?.detail?.reason, 'NOT_CHECKED');
});

// ---------------------------------------------------------------- L-2: the relay append marks only the store's own refusal
// The relay writer called directly (as relay-format-contract.test.mjs writers()), with a host check that throws a NOT_CHECKED
// look-alike, an IronTrellisError (which the append passes on unchanged), from inside the append's locked step. Red at e26674cd:
// session-writes marked it as raised by the store, so a caller would have renewed for it and asked the host again.
test('MR-430 L-2: a NOT_CHECKED look-alike thrown by the host\'s check inside the relay append is not marked as the store\'s refusal', { timeout: 60000 }, async t => {
  const f = await createRelayFixture(t);
  const seeded = await f.seedPending('mr430-a-l2');
  const config = configuration({ ...f.local });
  const store = openHistoryStore(config.historyFile, { witness: false }); t.after(() => store.close());
  const session = store.state().runtimeSessions.get(f.operatorSigner.session); assert.ok(session, 'the operator session is admitted');
  const native = relayWrites(store, config, f.operatorSigner.session, session, f.operatorSigner.signHash, undefined, f.storageBinding);
  const lookAlike = new IronTrellisError('WITNESS_UNAVAILABLE', false, 'look-alike: thrown by the host check, not by the store', { reason: 'NOT_CHECKED' });
  let hostCalls = 0;
  const before = f.events().length;
  await assert.rejects(withCompleteValidation(store, () => native.compensation({ intentId: seeded.intentId, kind: 'HELD', reason: 'test', commandId: 'mr430-a-l2' },
    () => { hostCalls += 1; throw lookAlike; })), (error) => {
    assert.equal(error, lookAlike, 'the host\'s own error comes back unchanged');
    assert.equal(isWitnessNotChecked(error), true, 'it has the shape of the refusal the renewal is made for');
    assert.equal(isStoreWitnessNotChecked(error), false, 'not marked as the store\'s refusal: the host threw it, so nothing renews for it and the host is not asked again');
    return true;
  });
  assert.equal(hostCalls, 1, 'the host check ran once');
  assert.equal(f.events().length, before, 'nothing written');
  // The contrast: the store's own refusal of the same shape is marked (the helper's input), so the test can tell the two apart.
  const storeLike = raisedByStore(new IronTrellisError('WITNESS_UNAVAILABLE', false, 'marked as the store\'s', { reason: 'NOT_CHECKED' }));
  assert.equal(isStoreWitnessNotChecked(storeLike), true, 'an error marked where the store raised it is the store\'s refusal');
});
