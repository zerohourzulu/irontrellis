// Reviewer-concurred AT093/094(g) errata controls only. Original strict red
// source/logs are retained separately; healthy e/f/h/i controls are unchanged.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { spawnSyncBounded } from './support/bounded-child.mjs'; // MR-475 addendum: bounded, the hang named
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { H2_TRACE, STORE_CUT, storeCounters } from '#test-seams';
import { createRelayFixture, deferred, turn, sleep, hooksWith } from './support/relay-fixture.mjs';

const STEP = 'execution/gatewaySharedCoreForStore/relayStep/work:1';
const capture = promise => promise.then(value => ({ value }), error => ({ error }));
const submitted = result => assert.equal(result.invocation?.status, 'SUBMITTED', JSON.stringify(result));
async function bounded(promise) {
  let timer;
  try { return await Promise.race([promise, new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('RELAY_BOUNDARY_TIMEOUT')), 8000); })]); }
  finally { clearTimeout(timer); }
}

// Observe existing production marks and actual disk appends. No Core query is
// made from a writer callback, and observer assertions run only after the work.
function observe(f) {
  const trace = [], appends = [], oldRecord = H2_TRACE.record, oldCut = STORE_CUT.hook;
  let lock;
  H2_TRACE.record = entry => {
    oldRecord(entry);
    const mark = { ...entry, counters: { ...storeCounters } }; trace.push(mark);
    if (entry.kind === 'LOCK') lock = { index: trace.length - 1, counters: { ...storeCounters } };
    if (entry.kind === 'UNLOCK') lock = undefined;
  };
  STORE_CUT.hook = name => {
    oldCut?.(name);
    if (name !== 'line-appended') return;
    const text = f.historyBytes().toString().trimEnd(), event = JSON.parse(text.slice(text.lastIndexOf('\n') + 1)).event;
    const row = { kind: 'APPEND', eventId: event.id, type: event.type, intentId: event.data.intentId,
      rowKind: event.data.kind, index: trace.length, lockIndex: lock?.index,
      lockCounters: lock?.counters, counters: { ...storeCounters } };
    trace.push(row); appends.push(row);
  };
  return { trace, appends, mark: entry => trace.push(entry), restore() { H2_TRACE.record = oldRecord; if (oldCut === undefined) delete STORE_CUT.hook; else STORE_CUT.hook = oldCut; } };
}
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const baselineBytes = readFileSync(new URL('./fixtures/relay-accepted-ffa-ordinary-validation.json', import.meta.url));
const baselineDigest = 'f9300cb187f164086d5dc1299537b968f9a207637874bc175225d7fb15f5efe4';
assert.equal(digest(baselineBytes), baselineDigest, 'measured accepted-base input is sealed');
const baseline = JSON.parse(baselineBytes);
assert.equal(baseline.acceptedBase.head, 'ffa247d0da82e567cb611d827a356be9b9b99bf6');
assert.equal(baseline.acceptedBase.tree, 'a525c4ff1cce7bf25e0226de739b6d90c57520ba');
assert.equal(baseline.measurement.harnessSha256, '05bfb536b3e29e212aa252db4c8f971b1b7e8fd47c8d384bc1f42341a543e082');
function emit(t, label, f, before, data) {
  const after = f.historyBytes();
  t.diagnostic('ERRATA093_JSON_BASE64 ' + Buffer.from(JSON.stringify({ label,
    historyBeforeBase64: before.toString('base64'), historyAfterBase64: after.toString('base64'),
    historyBeforeSha256: digest(before), historyAfterSha256: digest(after),
    baselineDigest, ...data })).toString('base64'));
}
function completeConcurredAtEveryAppend(observed, ids) {
  assert.equal(observed.appends.length, 8);
  const ordinary = [];
  for (const row of observed.appends) {
    assert.notEqual(row.lockIndex, undefined, 'each append holds its owned writer lock');
    const validation = observed.trace.slice(row.lockIndex + 1, row.index)
      .filter(e => e.kind === 'VALIDATE' || e.kind === 'CHEAP_CHECK')
      .map(e => ({ kind: e.kind, ...(Object.hasOwn(e, 'name') ? { name: e.name } : {}) }));
    assert.equal(validation.length, 1, JSON.stringify({ row, validation }));
    const prefixHashDelta = row.counters.poolPrefixHashes - row.lockCounters.poolPrefixHashes;
    const prefixByteDelta = row.counters.poolPrefixBytes - row.lockCounters.poolPrefixBytes;
    if (['TRANSACTION_INTENT_DECLARED', 'TRANSACTION_INTENT_ADMITTED', 'TRANSACTION_INTENT_CONSUMED'].includes(row.type)) {
      ordinary.push({ run: ids.indexOf(row.intentId) + 1, type: row.type, validation, prefixHashDelta,
        ...(row.type === 'TRANSACTION_INTENT_CONSUMED' ? {} : { prefixByteDelta }) });
    } else assert.ok(['RELAY_INTENT_RECORDED', 'REQUEST_REFUSED'].includes(row.type), row.type);
    if (!['TRANSACTION_INTENT_DECLARED', 'TRANSACTION_INTENT_ADMITTED'].includes(row.type)) {
      assert.deepEqual(validation, [{ kind: 'VALIDATE', name: row.type === 'TRANSACTION_INTENT_CONSUMED' ? 'V2' : 'AUXILIARY' }]);
      assert.equal(prefixHashDelta, 1, JSON.stringify(row)); assert.ok(prefixByteDelta > 0);
    }
  }
  assert.deepEqual(ordinary, baseline.projection, 'ordinary modes and hash increments equal measured accepted base');
}

// This adds counter/physical-append oracles to the literal committed FIFO/CAS
// scenario. The child is a genuine ordinary owner, not a fabricated history row.
test('AT093 accepted-base erratum: FIFO relay writes validate once and ordinary write modes match ffa', { timeout: 20000 }, async t => {
  const gate = deferred(), entered = deferred(), pending = []; let park = true, observed;
  t.after(async () => { park = false; gate.resolve(); await Promise.allSettled(pending); observed?.restore(); });
  const f = await createRelayFixture(t, { async connectorSignHash(hash, sign) { if (park) { entered.resolve(); await gate.promise; } return sign(hash); } });
  const shared = await f.openShared(), one = f.operation('boundary-fifo-one'), two = f.operation('boundary-fifo-two'), order = [];
  const before = f.historyBytes(); observed = observe(f); let conflicted, retry;
  const running = shared.run(one, f.adapter(), hooksWith(async (_context, relay) => {
    conflicted = await capture(relay.recordRelayIntent(f.intentInput(one.intentId)));
    assert.equal(conflicted.error?.code, 'HISTORY_CONFLICT');
    retry = await relay.recordRelayIntent(f.intentInput(one.intentId)); return { status: 'READY' };
  })).then(result => { order.push('run1'); return result; }); pending.push(running);
  await bounded(Promise.race([entered.promise, running.then(() => assert.fail('run settled before parked SIGN'))]));
  const marks = observed.trace.filter(e => e.kind === 'AWAIT').length;
  const second = shared.run(two, f.adapter(), hooksWith(async () => { order.push('hook2'); return { status: 'READY' }; })).then(result => { order.push('run2'); return result; }); pending.push(second);
  const recorder = shared.recording().connector.recordRefusal({ refusalId: 'refusal:boundary-fifo',
    request: { actorId: 'bea', action: 'queued-denied', resource: 'incident:42', claimedAt: f.clock.now() },
    connector: { connectorId: 'connector', refusalCode: 'UPSTREAM_TEST', detailDigest: '0x' + 'ef'.repeat(32) } }).then(result => { order.push('recorder'); return result; }); pending.push(recorder);
  await turn(); assert.deepEqual(order, []); assert.equal(observed.trace.filter(e => e.kind === 'AWAIT').length, marks);
  const source = `
const core=await import(${JSON.stringify(new URL('../src/index.ts', import.meta.url).href)});
const seams=await import(${JSON.stringify(new URL('./support/seams-live.mjs', import.meta.url).href)});
seams.resetStoreCountersForTests();
const owner=core.openLocalOwner({...${JSON.stringify({ historyFile: f.local.historyFile, domain: f.local.domain, owner: f.local.owner, controller: f.local.controller, witness: false })},now:()=>100});
try { await owner.createAgent({id:'foreign-boundary-sign'}); await owner.flush(); }
finally { owner.close(); }
process.stdout.write(JSON.stringify({kind:'ordinary-child-writer',counters:seams.storeCounters,trace:seams.h2Trace})+'\\n');`;
  const child = spawnSyncBounded(process.execPath, ['--experimental-strip-types', '--input-type=module', '-e', source], { encoding: 'utf8', timeout: 10000 });
  assert.equal(child.status, 0, child.stderr); const childDiagnostics = JSON.parse(child.stdout);
  park = false; gate.resolve();
  const [firstResult, secondResult, recorded] = await bounded(Promise.all([running, second, recorder]));
  submitted(firstResult); submitted(secondResult);
  assert.deepEqual(order, ['run1', 'hook2', 'run2', 'recorder']);
  assert.equal(f.rows(one.intentId).length, 1); assert.equal(f.rows(one.intentId)[0].event.id, retry.eventId);
  const events = f.events(), foreign = events.findIndex(e => e.type === 'AGENT_CREATED' && e.data.agentId === 'foreign-boundary-sign');
  assert.ok(foreign >= 0 && foreign < f.rows(one.intentId)[0].index);
  assert.ok(events.findIndex(e => e.type === 'TRANSACTION_INTENT_ADMITTED' && e.data.intentId === two.intentId) < events.findIndex(e => e.id === recorded.eventId));
  emit(t, 'AT093-concurred-validation', f, before, { case: 'AT093-local-write-validation', order, conflict: conflicted.error.code, child: childDiagnostics,
    childQualification: 'ordinary separate-process writer; parent per-append counters/marks cover only local shared Core writes', appends: observed.appends, trace: observed.trace });
  completeConcurredAtEveryAppend(observed, [one.intentId, two.intentId]);
  assert.equal(observed.appends.some(e => e.eventId === retry.eventId), true);
  assert.equal(observed.appends.some(e => e.eventId === recorded.eventId), true);
});


// The hook is genuinely synchronous. Keeping the original SIGN gate closed
// makes unexpected entry observable, while the concurred oracle requires none.
test('AT094(g) accepted erratum: a synchronous hook cancels its unbegun step without SIGN or V1', { timeout: 12000 }, async t => {
  const entered = deferred(), gate = deferred(), timeline = [], unhandled = [];
  let pending, running, closing, runSettled = false, closeSettled = false, signCount = 0, dispatchChecks = 0;
  const listener = error => unhandled.push({ name: error.name, message: error.message });
  process.on('unhandledRejection', listener);
  t.after(() => process.off('unhandledRejection', listener));
  t.after(async () => { gate.resolve(); await Promise.allSettled([running, closing].filter(Boolean)); });
  const f = await createRelayFixture(t, { async connectorSignHash(hash, sign) {
    signCount++; timeline.push({ kind: 'SIGN_ENTER' }); entered.resolve();
    await gate.promise; timeline.push({ kind: 'SIGN_RELEASED' }); return sign(hash);
  } });
  const shared = await f.openShared(), op = f.operation('exact-sync-throw');
  const before = f.historyBytes();
  // h2Trace is observed by the exact original helper's production seam.
  const observed = observe(f);
  try {
    const hooks = { ...hooksWith((_context, relay) => {
      timeline.push({ kind: 'HOOK_ENTER' }); pending = relay.recordRelayIntent(f.intentInput(op.intentId));
      timeline.push({ kind: 'STEP_CALLED' }); timeline.push({ kind: 'HOOK_THROW' });
      throw new Error('SYNTHETIC_EXACT_SYNC_THROW');
    }), noDispatchStart() { dispatchChecks++; timeline.push({ kind: 'DISPATCH_CHECK' }); return true; } };
    running = shared.run(op, f.adapter(), hooks).then(result => {
      runSettled = true; timeline.push({ kind: 'RUN_SETTLED', status: result.status }); return result;
    });
    const first = await bounded(Promise.race([entered.promise.then(() => 'SIGN_ENTERED'), running.then(() => 'RUN_SETTLED_BEFORE_SIGN')]));
    if (first === 'SIGN_ENTERED') gate.resolve(); // cleanup only; the exact zero-entry oracle below still fails
    const result = await running, step = await capture(pending);
    timeline.push({ kind: 'STEP_OBSERVED', ...(step.error === undefined ? { eventId: step.value.eventId } : {
      code: step.error.code, mayHaveCommitted: step.error.mayHaveCommitted, detail: step.error.detail }) });
    closing = shared.close().then(() => { closeSettled = true; timeline.push({ kind: 'CLOSE_SETTLED' }); });
    await closing;
    const atClose = f.historyBytes(); await sleep(1000); await turn();
    const late = f.historyBytes();
    emit(t, 'AT094g-concurred-unbegun-cancellation', f, before, { first, signCount, fixtureSignCount: f.signs(),
      runSettled, closeSettled, dispatchChecks, result, rows: f.rows(op.intentId).length, unhandled,
      timeline, appends: observed.appends, trace: observed.trace, atCloseBase64: atClose.toString('base64'),
      atCloseSha256: digest(atClose), lateSha256: digest(late), lateHistoryUnchanged: atClose.equals(late) });
    assert.equal(first, 'RUN_SETTLED_BEFORE_SIGN'); assert.equal(signCount, 0); assert.equal(f.signs(), 0);
    assert.equal(timeline.some(x => x.kind === 'SIGN_ENTER'), false);
    assert.equal(step.error?.code, 'INVALID_INPUT'); assert.equal(step.error?.detail?.reason, 'RELAY_STEP_CLOSED');
    assert.equal(step.error?.mayHaveCommitted, false); assert.equal(f.rows(op.intentId).length, 0);
    assert.equal(observed.trace.some(x => x.kind === 'VALIDATE' && x.name === 'V1'), false);
    assert.equal(result.status, 'NOT_DISPATCHED'); assert.equal(runSettled, true); assert.equal(closeSettled, true);
    assert.deepEqual(late, atClose); assert.deepEqual(unhandled, []);
  } finally { gate.resolve(); observed.restore(); }
});
