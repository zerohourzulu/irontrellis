// Native r4 AT064/065/066/069. Synthetic local finality reports exercise the
// production Gateway/Core boundary; this file does not qualify VM or chain parity.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalEncode } from '@ramex-labs/irontrellis';
import { IronTrellisError } from '../../core/dist/input.js';
import { setH2AwaitHook } from '../../core/test/support/seams-live.mjs';
import { createGateway } from '../dist/gateway.js';
import { encodeAnchorVerifyReport } from '../dist/anchor-profile/index.js';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';

const REGISTER = 'gateway/relay-await-001', ANCHOR = 'gateway/relay-await-003';
const relayTypes = new Set(['RELAY_INTENT_RECORDED', 'RELAY_RESULT_RECORDED', 'RELAY_COMPENSATION_RECORDED']);
const deferred = () => Promise.withResolvers();
const rows = (f) => f.state().events.filter(e => relayTypes.has(e.type) && e.data.intentId === f.operationId);
const kind = (e) => e.type === 'RELAY_INTENT_RECORDED' ? 'INTENT' : e.data.kind;
const errorData = e => ({ name: e.name, code: e.code, mayHaveCommitted: e.mayHaveCommitted,
  message: e.message, ...(Object.hasOwn(e, 'detail') ? { detail: e.detail } : {}), stack: e.stack });

/** Observe real error objects without replacing, throwing, or changing instanceof. */
function observeConflicts(ledger) {
  const previous = Object.getOwnPropertyDescriptor(IronTrellisError, Symbol.hasInstance);
  const original = previous?.value ?? Function.prototype[Symbol.hasInstance], seen = new WeakSet();
  Object.defineProperty(IronTrellisError, Symbol.hasInstance, { configurable: true, value(value) {
    const matches = Reflect.apply(original, this, [value]);
    if (matches && value.code === 'HISTORY_CONFLICT' && !seen.has(value)) {
      seen.add(value); ledger.conflicts.push(errorData(value));
    }
    return matches;
  } });
  return () => { if (previous) Object.defineProperty(IronTrellisError, Symbol.hasInstance, previous);
    else delete IronTrellisError[Symbol.hasInstance]; };
}

function save(f, ledger) {
  ledger.final = { head: f.state().head, operationId: f.operationId,
    admissionCount: f.state().events.filter(e => e.type === 'TRANSACTION_INTENT_ADMITTED' && e.data.intentId === f.operationId).length,
    relayRows: rows(f), providerCalls: f.countCalls(), attemptPresent: existsSync(f.paths().attempt),
    attemptFiles: readdirSync(f.config.storage).filter(n => n.endsWith('.attempt.json')) };
  const directory = process.env.RELAY_RACES_EVIDENCE;
  if (!directory) return;
  mkdirSync(directory, { recursive: true });
  writeFileSync(join(directory, `${ledger.id}.history.jsonl`), f.historyBytes());
  writeFileSync(join(directory, `${ledger.id}.json`), JSON.stringify(ledger, null, 2) + '\n');
  for (const [label, path] of [['attempt', f.paths().attempt], ['provider', join(dirname(f.local.historyFile), 'tickets.calls.jsonl')]]) {
    if (existsSync(path)) writeFileSync(join(directory, `${ledger.id}.${label}.original`), readFileSync(path));
  }
  console.log(JSON.stringify({ case: ledger.id, kinds: ledger.final.relayRows.map(kind),
    U: ledger.final.providerCalls, A: ledger.final.attemptPresent, answers: ledger.answers,
    conflicts: ledger.conflicts.map(e => ({ code: e.code, mayHaveCommitted: e.mayHaveCommitted, detail: e.detail })) }));
}

async function setup(t, id, { operator = false } = {}) {
  const handles = [], releases = [], pending = [], ledger = { id, nativeOnly: true, clocks: {}, signs: [], conflicts: [], answers: [] };
  let f;
  const restore = observeConflicts(ledger);
  // Registered before shared fixture cleanup: always unblock work and retain
  // original signed history/side-file bytes before the fixture deletes them.
  t.after(async () => {
    for (const release of releases) release();
    setH2AwaitHook(undefined);
    await Promise.allSettled(pending);
    try { if (f) save(f, ledger); }
    finally { restore(); for (const handle of handles) await handle.close(); }
  });
  f = await relayStorageFixture(t, { label: id });
  const signer = operator ? await f.installOperator() : undefined;
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: signer?.session ?? null, reason: id });
  const open = async (label, now = () => Date.now(), signGate) => {
    const connectorSigner = { session: f.connectorSigner.session, async signHash(hash) {
      const state = f.state(), entry = { handle: label, hash, clock: now(), head: state.head,
        relayStatus: state.relays.get(f.operationId)?.status ?? null };
      ledger.signs.push(entry);
      if (signGate?.armed) { signGate.armed = false; signGate.entry = entry; signGate.entered.resolve(); await signGate.release.promise; }
      return f.connectorSigner.signHash(hash);
    } };
    const opening = createGateway({ ...f.config, local: { ...f.local, now }, connectorSigner,
      anchoring: f.anchoring, relay: { expiresAfterMs: 60_000 } });
    pending.push(opening);
    const handle = await opening; handles.push(handle); return handle;
  };
  const run = handle => {
    const running = handle.run('create_incident_ticket', relayTitle).then(answer => { ledger.answers.push(answer); return answer; });
    pending.push(running); return running;
  };
  const persist = () => {
    const report = f.report(), encoded = encodeAnchorVerifyReport(canonicalEncode(report));
    const path = join(f.anchoring.reportDirectory, `${encoded.reportDigest.slice(2)}.json`);
    if (existsSync(path)) assert.equal(readFileSync(path, 'utf8'), encoded.canonicalText);
    else f.persist(report);
  };
  const park = async (handle, seam) => {
    const entered = deferred(), release = deferred(); releases.push(release.resolve);
    let reached = false;
    setH2AwaitHook(name => { if (name === seam && !reached) { reached = true; entered.resolve(); return release.promise; } });
    const running = run(handle);
    try { await enteredBeforeResult(entered, running, seam); }
    finally { setH2AwaitHook(undefined); }
    return { running, release: release.resolve };
  };
  const signGate = () => {
    const gate = { armed: true, entered: deferred(), release: deferred() };
    releases.push(gate.release.resolve); return gate;
  };
  return { f, ledger, open, run, park, persist, signGate, operator: signer };
}

async function enteredBeforeResult(entered, running, label) {
  await Promise.race([entered.promise, running.then(answer => assert.fail(`did not reach ${label}: ${JSON.stringify(answer)}`))]);
}
async function seed(c, handle) {
  const answer = await c.run(handle);
  assert.equal(answer.reason, 'DELAYED', JSON.stringify(answer));
  assert.equal(c.f.state().relays.get(c.f.operationId).status, 'PENDING');
  assert.equal(c.f.countCalls(), 0); assert.equal(existsSync(c.f.paths().attempt), false);
  return c.f.state().relays.get(c.f.operationId).expiresAt;
}
function assertRows(f, expected) { assert.deepEqual(rows(f).map(kind), expected); }
function assertNoSend(f) { assert.equal(f.countCalls(), 0); assert.equal(existsSync(f.paths().attempt), false); }
function assertOneSend(f) {
  assert.equal(f.countCalls(), 1); assert.equal(existsSync(f.paths().attempt), true);
  assert.equal(readdirSync(f.config.storage).filter(n => n.endsWith('.attempt.json')).length, 1);
}
function assertConflict(c) {
  assert.ok(c.ledger.conflicts.length > 0, 'an actual Core HISTORY_CONFLICT was observed');
  for (const error of c.ledger.conflicts) assert.equal(error.mayHaveCommitted, false);
}
function assertContestedSigns(c, relayStatus) {
  assertConflict(c);
  const contested = c.ledger.signs.filter(entry => entry.relayStatus === relayStatus);
  for (const handle of ['a', 'b']) {
    assert.ok(contested.some(entry => entry.handle === handle),
      `handle ${handle} entered SIGN while relay status was ${relayStatus}`);
  }
  assert.ok(contested.some(a => a.handle === 'a' && contested.some(b => b.handle === 'b'
    && a.head.hash === b.head.hash && a.head.position === b.head.position)),
  'both handles entered the contested SIGN window on the same history head');
}
function assertDispatchPair(answers) {
  assert.equal(answers.filter(a => a.dispatchPerformed === true).length, 1, JSON.stringify(answers));
  const other = answers.find(a => a.dispatchPerformed !== true);
  // waitBeforeInvoke's existing base result when its final start check finds
  // the winning call's attempt (execution.ts waitBeforeInvoke).
  assert.equal(other.status, 'OUTCOME_UNKNOWN', JSON.stringify(other));
  assert.equal(other.reason, 'DISPATCH_STATE_UNCERTAIN', JSON.stringify(other));
}

test('AT064 native: two handles register at relay-await-001 and send once', { timeout: 30_000 }, async t => {
  const c = await setup(t, 'AT064'), a = await c.open('a'), b = await c.open('b');
  const x = await c.park(a, REGISTER), y = await c.park(b, REGISTER);
  assertRows(c.f, []); assert.equal(c.f.state().intentAdmissions.size, 1);
  c.persist(); x.release(); y.release();
  const answers = await Promise.all([x.running, y.running]);
  assertRows(c.f, ['INTENT', 'ANCHORED']); assert.equal(c.f.state().intentAdmissions.size, 1);
  assertOneSend(c.f); assertDispatchPair(answers); assertContestedSigns(c, null);
});

test('AT065 native: two handles anchor at relay-await-003 and send once', { timeout: 30_000 }, async t => {
  const c = await setup(t, 'AT065'), a = await c.open('a'), b = await c.open('b');
  await seed(c, a); c.persist();
  const x = await c.park(a, ANCHOR), y = await c.park(b, ANCHOR);
  assertRows(c.f, ['INTENT']); x.release(); y.release();
  const answers = await Promise.all([x.running, y.running]);
  assertRows(c.f, ['INTENT', 'ANCHORED']); assertOneSend(c.f); assertDispatchPair(answers);
  assertContestedSigns(c, 'PENDING');
});

for (const close of ['CANCELLED', 'EXPIRED']) {
  test(`AT066 native: ${close} beats selected stale ANCHORED`, { timeout: 30_000 }, async t => {
    const c = await setup(t, `AT066-${close}`, { operator: close === 'CANCELLED' });
    let clock = Date.now(); const a = await c.open('a', () => clock);
    const deadline = await seed(c, a); c.persist();
    const x = await c.park(a, ANCHOR);
    if (close === 'CANCELLED') {
      const child = spawnSync(process.execPath, [fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url)), 'relay-cancel',
        '--config', c.f.configFile, '--operation', c.f.operationId, '--command-id', 'cancel:stale-anchor',
        '--reason', 'operator', '--operator-session', c.operator.session, '--operator-key', c.operator.keyFile],
      { encoding: 'utf8', timeout: 10_000 });
      c.ledger.operatorChild = { status: child.status, signal: child.signal, stdout: child.stdout, stderr: child.stderr,
        ...(child.error ? { error: { code: child.error.code, message: child.error.message } } : {}) };
      assert.equal(child.status, 0, child.stderr + child.stdout);
      assert.equal(JSON.parse(child.stdout).status, 'RECORDED');
      // CLI uses the real wall clock. Keep this ordinary-clock case current
      // after its row lands; distinct frozen clocks belong only to AT069.
      clock = Date.now(); c.ledger.clocks = { a: clock, deadline };
      assert.ok(clock >= c.f.state().head.canonicalTime);
    } else {
      clock = deadline + 1; c.ledger.clocks = { a: clock, b: clock, deadline };
      await c.open('b', () => clock);
    }
    assertRows(c.f, ['INTENT', close]); x.release(); const answer = await x.running;
    assert.equal(answer.reason, close === 'CANCELLED' ? 'RELAY_CANCELLED' : 'ANCHOR_EXPIRED', JSON.stringify(answer));
    assertRows(c.f, ['INTENT', close]); assertNoSend(c.f);
  });
}

test('AT069 native EXPIRED wins: parked real ANCHORED SIGN loses append conflict', { timeout: 30_000 }, async t => {
  const c = await setup(t, 'AT069-expired-wins');
  let xClock = Date.now(), yClock = xClock;
  const gate = c.signGate(); gate.armed = false;
  const x = await c.open('x', () => xClock, gate), deadline = await seed(c, x);
  xClock = deadline - 1; yClock = deadline + 1; c.ledger.clocks = { x: xClock, y: yClock, deadline };
  c.persist(); gate.armed = true;
  const running = c.run(x); await enteredBeforeResult(gate.entered, running, 'ANCHORED SIGN');
  assert.equal(gate.entry.relayStatus, 'PENDING'); assert.equal(gate.entry.clock, deadline - 1);
  await c.open('y', () => yClock);
  assertRows(c.f, ['INTENT', 'EXPIRED']);
  // The already requested signature retains its predeadline timestamp/head.
  // Future rereads must use a valid monotonic clock after Y advances time.
  xClock = c.f.state().head.canonicalTime;
  c.ledger.clocks.xAfterExpiryBeforeSignRelease = xClock;
  gate.release.resolve();
  const answer = await running;
  assertConflict(c); assertRows(c.f, ['INTENT', 'EXPIRED']); assertNoSend(c.f);
  assert.equal(answer.reason, 'ANCHOR_EXPIRED', JSON.stringify(answer));
});

test('AT069 native ANCHORED wins: parked real EXPIRED SIGN loses append conflict', { timeout: 30_000 }, async t => {
  const c = await setup(t, 'AT069-anchored-wins');
  let xClock = Date.now(), yClock = xClock;
  const x = await c.open('x', () => xClock), deadline = await seed(c, x);
  xClock = deadline - 1; yClock = deadline + 1; c.ledger.clocks = { x: xClock, y: yClock, deadline };
  c.persist(); const gate = c.signGate(), openingY = c.open('y', () => yClock, gate);
  await enteredBeforeResult(gate.entered, openingY, 'EXPIRED SIGN');
  assert.equal(gate.entry.relayStatus, 'PENDING'); assert.equal(gate.entry.clock, deadline + 1);
  const answer = await c.run(x);
  assert.equal(answer.dispatchPerformed, true, JSON.stringify(answer));
  assertRows(c.f, ['INTENT', 'ANCHORED']); gate.release.resolve(); await openingY;
  assertConflict(c); assertRows(c.f, ['INTENT', 'ANCHORED']); assertOneSend(c.f);
  const anchor = rows(c.f).find(e => kind(e) === 'ANCHORED'); assert.ok(anchor.timestamp < deadline);
  assert.equal(c.ledger.signs.filter(e => e.handle === 'y').length, 1, 'losing expiry rereads and skips without another SIGN');
});
