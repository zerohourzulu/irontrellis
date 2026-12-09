// E-13 / GW-04: the same actual reason can have Base or relayStop provenance.
// These native controls use real Gateway/Core and bounded owner-file I/O faults;
// offline fixture reports establish no public-chain or VM qualification.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createHash } from 'node:crypto';
import { join, resolve } from 'node:path';
import { syncBuiltinESMExports } from 'node:module';
import { openHistoryStore } from '@ramex-labs/irontrellis';
import { RELAY_CODES } from '@ramex-labs/irontrellis/adapter';
import { setH2AwaitHook } from '../../core/test/support/seams-live.mjs';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';

const storageText = Object.freeze({
  message: 'The history refused this write (STORAGE_UNAVAILABLE). Nothing was written.',
  nextStep: 'Run irontrellis verify, then relay-queue --operation <id>, and decide again from what they show.',
});
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const relayRows = f => f.state().events.filter(e => ['RELAY_INTENT_RECORDED', 'RELAY_RESULT_RECORDED', 'RELAY_COMPENSATION_RECORDED'].includes(e.type));

async function setup(t, label) {
  const f = await relayStorageFixture(t, { label: `provenance-${label}` });
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: null, reason: 'provenance' });
  let now = Math.max(Date.now(), f.state().head.canonicalTime), signs = 0;
  const gateway = await f.open({ local: { ...f.local, now: () => now },
    connectorSigner: { session: f.connectorSigner.session, signHash(hash) { signs++; return f.connectorSigner.signHash(hash); } },
    relay: { expiresAfterMs: 60_000 } });
  const pending = await gateway.run('create_incident_ticket', relayTitle);
  assert.equal(pending.status, 'NOT_DISPATCHED', JSON.stringify(pending));
  assert.equal(pending.reason, 'DELAYED');
  assert.equal(f.state().relays.get(f.operationId).status, 'PENDING');
  assert.equal(f.countCalls(), 0); assert.equal(fs.existsSync(f.paths().attempt), false);
  return { f, gateway, signs: () => signs, expire() { now = f.state().relays.get(f.operationId).expiresAt + 1; } };
}

// Observe and rethrow the very same actual Core writer error. No manufactured
// exception or private writer result supplies the relayStop.
function writerErrors(f) {
  const read = openHistoryStore(f.local.historyFile, { inspect: true, witness: false });
  const prototype = Object.getPrototypeOf(read), original = prototype.withExclusiveWriter;
  read.close(); const errors = [];
  prototype.withExclusiveWriter = function (...args) {
    try { return Reflect.apply(original, this, args); }
    catch (error) {
      if (this.path === f.local.historyFile) errors.push({ code: error.code, name: error.name,
        mayHaveCommitted: error.mayHaveCommitted,
        ...(Object.hasOwn(error, 'detail') ? { detail: error.detail } : {}) });
      throw error;
    }
  };
  return { errors, restore() { prototype.withExclusiveWriter = original; } };
}

function callStack() {
  const previousLimit = Error.stackTraceLimit;
  try { Error.stackTraceLimit = 40; return new Error('owner-file read observation').stack; }
  finally { Error.stackTraceLimit = previousLimit; }
}

function boundedOpenFault(t, f, path, armAt, limit, eligible = () => true) {
  const originalOpen = fs.openSync, originalRead = fs.readFileSync;
  const targetStat = fs.statSync(path), trace = [], faults = [], healthyNoStartReads = [];
  let armed = false;
  const restoreFault = () => { fs.openSync = originalOpen; syncBuiltinESMExports(); setH2AwaitHook(undefined); };
  const restore = () => { fs.readFileSync = originalRead; restoreFault(); };
  // This reader only forwards the actual bytes and records metadata after the
  // bounded fault is over. It proves the real later no-start reads succeeded.
  fs.readFileSync = function (...args) {
    const bytes = Reflect.apply(originalRead, this, args);
    if (faults.length === limit && typeof args[0] === 'number') {
      const stack = callStack();
      if (/safelyAbsent/.test(stack)) {
        const stat = fs.fstatSync(args[0]);
        if (stat.dev === targetStat.dev && stat.ino === targetStat.ino) healthyNoStartReads.push({
          bytes: Buffer.byteLength(bytes), sha256: digest(bytes), stack,
          writerLockPresent: fs.existsSync(f.local.historyFile + '.writer-lock') });
      }
    }
    return bytes;
  };
  fs.openSync = function (value, ...args) {
    if (armed && typeof value === 'string' && resolve(value) === resolve(path)) {
      const stack = callStack();
      if (!eligible(stack)) return Reflect.apply(originalOpen, this, [value, ...args]);
      faults.push({ code: 'EIO', path: value, stack,
        writerLockPresent: fs.existsSync(f.local.historyFile + '.writer-lock'), armedBy: armAt });
      // Base retries its first direct generation read. Fail exactly those two
      // direct opens in that one logical invocation; the actual relay writer
      // needs only one failure. Restore openSync BEFORE the final throw.
      if (faults.length === limit) restoreFault();
      throw Object.assign(new Error('bounded synthetic owner-file read EIO'), { code: 'EIO' });
    }
    return Reflect.apply(originalOpen, this, [value, ...args]);
  };
  syncBuiltinESMExports();
  setH2AwaitHook(name => { trace.push(name); if (name === armAt) armed = true; });
  t.after(restore);
  return { faults, trace, healthyNoStartReads, restore };
}

function retain(t, label, h, before, answer, extra = {}) {
  const after = h.f.historyBytes(), data = { label, answer, historyBeforeSha256: digest(before), historyAfterSha256: digest(after),
    historyBytesUnchanged: before.equals(after), H: h.f.state().events.length, relayRows: relayRows(h.f),
    U: h.f.countCalls(), A: fs.existsSync(h.f.paths().attempt), ...extra };
  if (process.env.RELAY_CALL_PROVENANCE_EVIDENCE) {
    const directory = resolve(process.env.RELAY_CALL_PROVENANCE_EVIDENCE);
    fs.mkdirSync(directory, { recursive: true });
    fs.writeFileSync(join(directory, label + '.json'), JSON.stringify(data, null, 2) + '\n');
    fs.writeFileSync(join(directory, label + '.before.history.jsonl'), before);
    fs.writeFileSync(join(directory, label + '.after.history.jsonl'), after);
  }
  t.diagnostic('CALL_PROVENANCE ' + JSON.stringify({ label, answer, historyBytesUnchanged: data.historyBytesUnchanged,
    H: data.H, U: data.U, A: data.A, faults: extra.faults?.length, writerErrors: extra.writerErrors }));
  return data;
}

for (const origin of ['Base', 'relayStop']) {
  test(`E-13 ${origin}: actual STORAGE_UNAVAILABLE keeps its own output provenance`, { timeout: 30_000 }, async t => {
    const h = await setup(t, origin), f = h.f;
    if (origin === 'relayStop') h.expire();
    const before = f.historyBytes(), signsBefore = h.signs(), observer = writerErrors(f);
    const target = origin === 'Base' ? join(f.config.storage, 'irontrellis-storage-generation.json') : f.requestPath();
    const retainedFile = fs.readFileSync(target);
    const faultLimit = origin === 'Base' ? 2 : 1;
    const fault = boundedOpenFault(t, f, target, origin === 'Base' ? 'before-invoke' : 'gateway/relay-await-002', faultLimit,
      origin === 'Base' ? stack => /generationFor/.test(stack) && /beforeInvoke/.test(stack) && !/inspectStorageGenerationView/.test(stack) : () => true);
    let answer;
    try { answer = await h.gateway.run('create_incident_ticket', relayTitle); }
    finally { fault.restore(); observer.restore(); }
    const data = retain(t, origin, h, before, answer, { faults: fault.faults, awaitTrace: fault.trace,
      writerErrors: observer.errors, signsDuringCall: h.signs() - signsBefore, healthyNoStartReads: fault.healthyNoStartReads });
    assert.equal(fault.faults.length, faultLimit, 'exactly the bounded intended real file opens failed');
    assert.ok(fault.healthyNoStartReads.length > 0, 'after fault restoration, actual Base safelyAbsent read the intact target file');
    assert.ok(fault.healthyNoStartReads.every(read => read.sha256 === digest(retainedFile)), 'no-start read the unchanged original bytes');
    assert.deepEqual(fs.readFileSync(target), retainedFile, 'the file was never changed or removed');
    assert.equal(data.historyBytesUnchanged, true);
    assert.equal(data.U, 0); assert.equal(data.A, false);
    assert.equal(relayRows(f).filter(e => e.type === 'RELAY_COMPENSATION_RECORDED').length, 0);
    assert.equal(answer.status, 'NOT_DISPATCHED', JSON.stringify(answer));
    assert.equal(answer.reason, 'STORAGE_UNAVAILABLE');
    assert.equal(answer.dispatchPerformed, false); assert.equal(answer.externalOutcome, 'NOT_PROVEN');
    if (origin === 'Base') {
      assert.equal(fault.faults[0].writerLockPresent, false);
      assert.match(fault.faults[0].stack, /checkStorageGeneration/);
      assert.match(fault.faults[0].stack, /beforeInvoke/);
      assert.doesNotMatch(fault.faults[0].stack, /relayDispatchNotStarted/);
      assert.equal(h.signs(), signsBefore, 'no relay writer signed');
      assert.equal(observer.errors.length, 0, 'no relay writer supplied the refusal');
      assert.equal(Object.hasOwn(answer, 'message'), false, 'Base STORAGE_UNAVAILABLE gets no relay-added message');
      assert.equal(Object.hasOwn(answer, 'nextStep'), false, 'Base STORAGE_UNAVAILABLE gets no relay-added nextStep');
    } else {
      assert.equal(fault.faults[0].writerLockPresent, true);
      assert.match(fault.faults[0].stack, /relayDispatchNotStarted/);
      assert.match(fault.faults[0].stack, /relayHostCheck/);
      assert.ok(observer.errors.some(error => error.code === 'TRANSITION_REJECTED' && error.mayHaveCommitted === false
        && error.detail?.reason === 'HOST_PRECONDITION_REFUSED' && error.detail?.hostCode === 'STORAGE_UNAVAILABLE'),
      'the actual locked EXPIRED writer returned the typed host refusal');
      assert.equal(h.signs() - signsBefore, 1, 'the actual EXPIRED candidate was signed');
      assert.equal(answer.message, storageText.message);
      assert.equal(answer.nextStep, storageText.nextStep);
      assert.equal(Object.hasOwn(RELAY_CODES.call, 'STORAGE_UNAVAILABLE'), true,
        'the actually relay-selected reason has an explicit own call catalog entry');
      assert.deepEqual(RELAY_CODES.call.STORAGE_UNAVAILABLE, storageText);
    }
  });
}

test('E-13 connected positive: the same current Gateway and retained-request path sends once', { timeout: 30_000 }, async t => {
  const h = await setup(t, 'healthy'), before = h.f.historyBytes();
  h.f.persist();
  const answer = await h.gateway.run('create_incident_ticket', relayTitle);
  const data = retain(t, 'healthy', h, before, answer);
  assert.equal(answer.status, 'RESPONSE_RETAINED', JSON.stringify(answer));
  assert.equal(answer.dispatchPerformed, true); assert.equal(answer.canonicalDisposition, 'SUBMITTED');
  assert.equal(data.U, 1); assert.equal(data.A, true);
  assert.deepEqual(relayRows(h.f).map(e => e.type === 'RELAY_INTENT_RECORDED' ? 'INTENT' : e.data.kind), ['INTENT', 'ANCHORED']);
});
