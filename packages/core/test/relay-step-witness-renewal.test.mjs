// AT092's configured-witness component, using real HTTP, signatures and rows.
import test from 'node:test';
import assert from 'node:assert/strict';
import { copyFileSync, existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { H2_TRACE, STORE_CUT, h2AwaitHook, setH2AwaitHook, storeCounters, resetStoreCountersForTests } from '#test-seams';
import { createRelayFixture, hooksWith, sleep } from './support/relay-fixture.mjs';
import { startFakeWitness } from './helpers/fake-witness.mjs';

const STEP = 'execution/gatewaySharedCoreForStore/relayStep/work:1';
const RENEW = 'witness/renew-read';
const rowKind = event => event.data.kind ?? event.type;

test('AT092 witness: each real EXPIRED/INTENT/ANCHORED hook step renews before SIGN and append', { timeout: 30_000 }, async t => {
  const trace = [], exchanges = [], appends = [], steps = [], writes = [];
  const oldRecord = H2_TRACE.record, oldCut = STORE_CUT.hook, oldAwait = h2AwaitHook;
  let witness, f, shared, queued, old, activeLock, phase = 'SETUP', step = 0, restored = false;
  const mark = entry => {
    const index = trace.length;
    trace.push({ ...entry, index, phase, step, counters: { ...storeCounters } });
    return index;
  };
  const restore = () => {
    if (restored) return;
    restored = true; H2_TRACE.record = oldRecord; setH2AwaitHook(oldAwait);
    if (oldCut === undefined) delete STORE_CUT.hook; else STORE_CUT.hook = oldCut;
  };
  // Registered before the fixture's cleanup, so failure receipts retain the
  // actual signed history before that helper removes its synthetic directory.
  t.after(async () => {
    try {
      phase = 'CLEANUP';
      await Promise.allSettled([shared?.close(), queued?.shared.close(), old?.shared.close()]);
      if (f !== undefined) await f.owner.flush();
      const directory = process.env.RELAY_092_WITNESS_EVIDENCE;
      if (directory !== undefined) {
        mkdirSync(directory, { recursive: true });
        const save = (name, value) => writeFileSync(join(directory, name), JSON.stringify(value, null, 2) + '\n');
        save('observation.json', { trace, exchanges, appends, steps, writes });
        if (witness !== undefined) save('witness.json', { url: witness.url, verifierKey: witness.verifierKey,
          origin: witness.origin, entries: witness.entries, requests: witness.state.requests, statements: witness.state.statements });
        if (f !== undefined) {
          copyFileSync(f.local.historyFile, join(directory, 'history.jsonl'));
          const statePath = `${f.local.historyFile}.witness.json`;
          if (existsSync(statePath)) copyFileSync(statePath, join(directory, 'history.witness.json'));
        }
      }
    } finally { restore(); await witness?.close(); }
  });

  witness = await startFakeWitness({ name: 'relay-three-step-renewal', seed: 12902 });
  const policy = { witnesses: [{ url: witness.url, verifierKey: witness.verifierKey }], quorum: 1,
    mode: 'sync', maxUnwitnessedEvents: 1000, requireOnOpen: true, cacheMs: 0,
    // The existing transport option forwards actual loopback fetch. A cloned
    // response retains exact signed receipts; no response or state is supplied.
    async fetch(input, init) {
      const url = new URL(typeof input === 'string' || input instanceof URL ? input : input.url);
      assert.equal(url.origin, witness.url);
      const exchange = { method: init?.method ?? 'GET', url: url.href, start: mark({ kind: 'HTTP_START', method: init?.method ?? 'GET', path: url.pathname }) };
      if (init?.body !== undefined) exchange.requestBody = String(init.body);
      exchanges.push(exchange);
      const response = await fetch(input, init);
      exchange.status = response.status; exchange.responseText = await response.clone().text();
      exchange.finish = mark({ kind: 'HTTP_COMPLETE', method: exchange.method, path: url.pathname, status: response.status });
      return response;
    } };
  f = await createRelayFixture(t, { witness: policy, async connectorSignHash(hash, sign) {
    const enter = mark({ kind: 'SIGN_ENTER', hash });
    const signature = await sign(hash);
    mark({ kind: 'SIGN_RETURN', enter }); return signature;
  } });
  queued = await f.seedOverdue('witness-queued'); old = await f.seedOverdue('witness-other');
  shared = await f.openShared();
  phase = 'QUEUED_POSITIVE';
  const outside = await shared.recording().connector.recordRelayExpired({ intentId: queued.intentId });
  assert.equal(f.rows(queued.intentId).at(-1).event.id, outside.eventId);
  assert.equal(f.state().relays.get(queued.intentId).status, 'EXPIRED');

  H2_TRACE.record = entry => {
    oldRecord(entry);
    const index = mark(entry);
    if (entry.kind === 'LOCK') activeLock = { index, counters: { ...storeCounters } };
    if (entry.kind === 'UNLOCK') activeLock = undefined;
  };
  STORE_CUT.hook = name => {
    oldCut?.(name);
    if (name !== 'line-appended') return;
    const text = f.historyBytes().toString().trimEnd();
    const event = JSON.parse(text.slice(text.lastIndexOf('\n') + 1)).event;
    const row = { eventId: event.id, type: event.type, rowKind: rowKind(event), intentId: event.data.intentId,
      lockIndex: activeLock?.index, lockCounters: activeLock?.counters, counters: { ...storeCounters } };
    row.index = mark({ kind: 'APPEND', ...row }); appends.push(row);
  };
  setH2AwaitHook(name => {
    const prior = oldAwait?.(name);
    if (phase !== 'HOOK' || name !== STEP) return prior;
    step++; const workIndex = trace.at(-1).index;
    // requireOnOpen deliberately shares a fresh check for at least 1000ms;
    // age the real wall-clock view rather than changing the logical clock.
    return (async () => {
      if (prior !== undefined) await prior;
      await sleep(1100);
      steps.push({ step, workIndex, staleIndex: mark({ kind: 'STALE_WINDOW_COMPLETE', waitedMs: 1100 }) });
    })();
  });
  const op = f.operation('witness-three-step');
  const result = await shared.run(op, f.adapter(), hooksWith(async (_context, relay) => {
    phase = 'HOOK';
    for (const call of [() => relay.recordRelayExpired({ intentId: old.intentId }),
      () => relay.recordRelayIntent(f.intentInput(op.intentId)), () => relay.recordRelayResult(f.resultInput(op.intentId))]) {
      resetStoreCountersForTests(); writes.push(await call());
    }
    phase = 'AFTER_HOOK'; return { status: 'READY' };
  }));
  phase = 'ASSERTIONS';
  assert.equal(result.invocation?.status, 'SUBMITTED', JSON.stringify(result));
  assert.equal(step, 3); assert.equal(writes.length, 3);
  const actualRows = f.rows().filter(({ event }) => writes.some(write => write.eventId === event.id));
  assert.deepEqual(actualRows.map(({ event }) => rowKind(event)), ['EXPIRED', 'RELAY_INTENT_RECORDED', 'ANCHORED']);
  assert.deepEqual(actualRows.map(({ event }) => event.data.intentId), [old.intentId, op.intentId, op.intentId]);
  assert.deepEqual(actualRows.map(({ event }) => event.id), writes.map(write => write.eventId));
  const events = f.events(), admission = events.findIndex(event => event.type === 'TRANSACTION_INTENT_ADMITTED' && event.data.intentId === op.intentId);
  assert.ok(actualRows.every(({ index }) => index > admission));
  const firstV1 = trace.find(entry => entry.kind === 'VALIDATE' && entry.name === 'V1'); assert.ok(firstV1);
  for (const entry of steps) {
    const row = appends.find(row => row.eventId === writes[entry.step - 1].eventId); assert.ok(row);
    const interval = trace.slice(entry.staleIndex + 1, row.index);
    const renew = interval.filter(mark => mark.kind === 'AWAIT' && mark.name === RENEW);
    const signs = interval.filter(mark => mark.kind === 'SIGN_ENTER');
    assert.equal(renew.length, 1); assert.equal(signs.length, 1);
    const reads = exchanges.filter(exchange => exchange.method === 'GET' && /^\/v1\/histories\/0x[0-9a-f]{64}$/.test(new URL(exchange.url).pathname)
      && entry.staleIndex < exchange.start && exchange.finish < signs[0].index);
    assert.equal(reads.length, 1, 'one completed real history renewal before each native signature');
    assert.ok(renew[0].index < reads[0].start && reads[0].finish < signs[0].index && signs[0].index < row.index);
    const reply = JSON.parse(reads[0].responseText);
    assert.equal(reads[0].status, 200); assert.equal(typeof reply.latestNote, 'string');
    assert.equal(typeof reply.checkpoint, 'string'); assert.ok(reply.latest?.receipt);
    assert.ok(Number.isInteger(row.lockIndex));
    const validation = trace.slice(row.lockIndex + 1, row.index).filter(mark => ['VALIDATE', 'CHEAP_CHECK'].includes(mark.kind));
    assert.deepEqual(validation.map(({ kind, name }) => [kind, name]), [['VALIDATE', 'AUXILIARY']]);
    assert.equal(row.counters.poolPrefixHashes - row.lockCounters.poolPrefixHashes, 1);
    assert.ok(row.counters.poolPrefixBytes > row.lockCounters.poolPrefixBytes);
    assert.ok(row.index < firstV1.index);
    Object.assign(entry, { eventId: row.eventId, rowKind: row.rowKind, renewalIndex: renew[0].index,
      httpCompleteIndex: reads[0].finish, signIndex: signs[0].index, lockIndex: row.lockIndex,
      validationIndex: validation[0].index, appendIndex: row.index, v1Index: firstV1.index,
      appendLockPrefixHashes: row.counters.poolPrefixHashes - row.lockCounters.poolPrefixHashes });
  }
  assert.deepEqual(writes.map(write => Object.keys(write)), [['eventId'], ['eventId'], ['eventId']]);
  assert.ok(writes.every(Object.isFrozen));
  await shared.close();
  t.diagnostic(JSON.stringify({ component: 'AT092 configured witness only', outsideEventId: outside.eventId, steps,
    qualification: 'renewal precedes writer lock; each physical append has its own complete locked validation; native synthetic loopback only' }));
});
