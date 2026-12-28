// RCR-TEST-02: native product locked-host slices of AT110(m)/AT057(c).
// Real gateway-prepared PENDING chains, not full killed/ANCHORED/CLI/VM setup.
// Actual operations, constructor, signer and host are imported unchanged.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import { join } from 'node:path';
import { relayCommandRowId } from '../../core/dist/index.js';
import { openHistoryStore } from '../../core/dist/store.js';
import { relayCancel, relayHold } from '../dist/operations.js';
import { setH2AwaitHook, bindHistoryReadPathForTests, startHistoryReadCaptureForTests,
  resetHistoryReadsForTests, stopHistoryReadCaptureForTests, snapshotHistoryReadsForTests } from '../../core/test/support/seams-live.mjs';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';

const SIGN = 'execution/guardedSigner/signHash:1';
const digest = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const errorData = error => ({ name: error?.name, code: error?.code, message: error?.message,
  detail: error?.detail, ownKeys: error && typeof error === 'object' ? Object.keys(error) : [], stack: error?.stack });
async function bounded(promise, label) {
  let timer;
  try { return await Promise.race([promise, new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(label)), 8000); })]); }
  finally { clearTimeout(timer); }
}
function save(directory, name, value, raw = false) {
  fs.writeFileSync(join(directory, name), raw ? value : JSON.stringify(value, null, 2) + '\n', { flag: 'wx' });
}
const rowsFor = (f, id) => f.state().events.filter(event => event.id === id);

// Passive observers only: each original native call/callback is delegated once,
// original values/errors are returned/rethrown, and all descriptors are restored.
function observeNative(f, observation, canonical) {
  const originals = new Map(), fds = new Map();
  const storage = f.config.storage;
  // f21 round 4 (U3): either separator; on Windows the product joins storage paths with a backslash.
  const target = path => typeof path === 'string' && (path === storage || path.startsWith(storage + '/') || path.startsWith(storage + '\\'));
  for (const method of ['lstatSync', 'openSync', 'readFileSync', 'closeSync']) {
    const descriptor = Object.getOwnPropertyDescriptor(fs, method); originals.set(method, descriptor);
    Object.defineProperty(fs, method, { ...descriptor, value: function (...args) {
      const path = typeof args[0] === 'number' ? fds.get(args[0]) : args[0];
      const event = target(path) ? { method, path, phase: observation.faultInjected ? 'after-fault' : 'precheck',
        writerDepth: observation.writerDepth, stack: new Error('passive native storage observation').stack } : undefined;
      if (event) observation.fs.push(event);
      try {
        const value = Reflect.apply(descriptor.value, this, args);
        if (method === 'openSync' && target(path)) fds.set(value, path);
        if (event) event.ok = true;
        return value;
      } catch (error) { if (event) { event.ok = false; event.error = errorData(error); } throw error; }
      finally { if (method === 'closeSync') fds.delete(args[0]); }
    } });
  }
  const sign = Object.getOwnPropertyDescriptor(crypto, 'sign');
  Object.defineProperty(crypto, 'sign', { ...sign, value: function (...args) {
    observation.nativeSigns++; observation.order.push('native-sign'); return Reflect.apply(sign.value, this, args);
  } });
  const probe = openHistoryStore(canonical, { witness: false }), prototype = Object.getPrototypeOf(probe);
  const writer = Object.getOwnPropertyDescriptor(prototype, 'withExclusiveWriter'); probe.close();
  assert.equal(typeof writer?.value, 'function');
  Object.defineProperty(prototype, 'withExclusiveWriter', { ...writer, value: function (callback) {
    const selected = this.path === canonical;
    return Reflect.apply(writer.value, this, [function (...args) {
      if (selected) observation.writerDepth++;
      try { return Reflect.apply(callback, this, args); }
      finally { if (selected) observation.writerDepth--; }
    }]);
  } });
  syncBuiltinESMExports();
  return () => {
    Object.defineProperty(prototype, 'withExclusiveWriter', writer);
    Object.defineProperty(crypto, 'sign', sign);
    for (const [method, descriptor] of originals) Object.defineProperty(fs, method, descriptor);
    syncBuiltinESMExports();
  };
}

for (const variant of ['retained-request-lost', 'folder-replaced']) {
  test(`RCR-TEST-02 ${variant}: actual product host refuses storage changed during operator SIGN`, { timeout: 25_000 }, async t => {
    const stackLimit = Error.stackTraceLimit; Error.stackTraceLimit = 100; t.after(() => { Error.stackTraceLimit = stackLimit; });
    const entered = Promise.withResolvers(), release = Promise.withResolvers();
    const observation = { nativeSigns: 0, signGateEntries: 0, writerDepth: 0, faultInjected: false, fs: [], order: [] };
    let running, heldRequest, originalRequest, restore;
    const cleanup = async () => {
      release.resolve(); if (running) await Promise.allSettled([running]); setH2AwaitHook(undefined);
      restore?.(); restore = undefined;
      if (heldRequest && fs.existsSync(heldRequest)) { fs.renameSync(heldRequest, originalRequest); heldRequest = undefined; }
      if (snapshotHistoryReadsForTests().captureEnabled) stopHistoryReadCaptureForTests();
    };
    // Release/reset observers before fixture resource and temporary-file cleanup.
    t.after(cleanup);
    const f = await relayStorageFixture(t, { label: `product-lock-${variant}` }), operator = await f.installOperator();
    await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'product-lock-test' });
    const gateway = await f.open({ relay: { expiresAfterMs: 60_000 } });
    const initial = await gateway.run('create_incident_ticket', relayTitle);
    assert.equal(initial.status, 'NOT_DISPATCHED', JSON.stringify(initial)); assert.equal(initial.reason, 'DELAYED');
    assert.equal(f.state().relays.get(f.operationId).status, 'PENDING');
    assert.equal(fs.existsSync(f.requestPath()), true); assert.equal(fs.existsSync(f.paths().attempt), false); assert.equal(f.countCalls(), 0);
    const directory = process.env.RELAY_PRODUCT_STORAGE_EVIDENCE
      ? join(process.env.RELAY_PRODUCT_STORAGE_EVIDENCE, variant) : join(f.directory, 'product-lock-artifacts');
    fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
    const before = f.historyBytes(), beforeHead = f.state().head;
    save(directory, 'history-before.jsonl', before, true);
    const probe = openHistoryStore(f.local.historyFile, { witness: false }), canonical = probe.path; probe.close();
    bindHistoryReadPathForTests(f.local.historyFile, canonical); bindHistoryReadPathForTests(canonical, canonical);
    startHistoryReadCaptureForTests(); resetHistoryReadsForTests();
    restore = observeNative(f, observation, canonical);
    setH2AwaitHook(name => {
      if (name === SIGN) {
        observation.signGateEntries++; observation.order.push('operator-SIGN-gate');
        entered.resolve(); return release.promise;
      }
    });
    const commandId = `storage-sign-${variant}`, expectedEventId = relayCommandRowId(f.operationId, commandId);
    const input = { configFile: f.configFile, operationId: f.operationId, commandId,
      operatorSession: operator.session, operatorKey: operator.keyFile, reason: 'product-lock-test' };
    const command = variant === 'retained-request-lost' ? relayCancel : relayHold;
    running = command(input);
    try {
      await bounded(Promise.race([entered.promise, running.then(answer => assert.fail(`command settled before SIGN gate: ${JSON.stringify(answer)}`))]), 'SIGN not entered');
      assert.equal(observation.signGateEntries, 1); assert.equal(observation.nativeSigns, 0, 'existing H2 SIGN hook precedes native signing');
      const request = f.requestPath(), attempt = f.paths().attempt;
      assert.ok(observation.fs.some(event => event.path === request && event.ok && /relayOperatorDecision/.test(event.stack)
        && /relayRequestPresent/.test(event.stack)), 'actual product retained-request precheck passed before SIGN');
      assert.ok(observation.fs.some(event => event.path === attempt && !event.ok && event.error.code === 'ENOENT'
        && /relayOperatorDecision/.test(event.stack)), 'actual product attempt precheck established absence before SIGN');
      const atSign = snapshotHistoryReadsForTests();
      assert.deepEqual(atSign.spans.filter(span => ['relayHostCheck', 'relayDispatchNotStarted'].includes(span.name)), [], 'locked product hosts have not run before SIGN returns');
      assert.deepEqual(f.historyBytes(), before); assert.deepEqual(f.state().head, beforeHead);
      if (variant === 'retained-request-lost') {
        originalRequest = request; heldRequest = `${request}.held-by-native-test`;
        fs.renameSync(request, heldRequest); assert.equal(fs.existsSync(request), false);
      } else {
        const old = f.replaceStorage();
        assert.equal(fs.existsSync(old), true); assert.equal(fs.existsSync(request), false);
        save(directory, 'folder-replacement.json', { configuredFolder: f.config.storage, retainedOriginalFolder: old });
      }
      const atFault = f.historyBytes(); save(directory, 'history-at-fault.jsonl', atFault, true);
      assert.deepEqual(atFault, before); assert.deepEqual(f.state().head, beforeHead);
      observation.faultInjected = true; observation.order.push('side-file-fault'); release.resolve();
      const answer = await bounded(running, 'product command did not settle');
      const afterBytes = f.historyBytes(), afterHead = f.state().head, rows = rowsFor(f, expectedEventId);
      const historyObservation = snapshotHistoryReadsForTests();
      save(directory, 'history-after.jsonl', afterBytes, true);
      const proof = { variant, command: variant === 'retained-request-lost' ? 'relayCancel' : 'relayHold', expectedEventId,
        input, answer, beforeHead, afterHead, historyBeforeSha256: digest(before), historyAfterSha256: digest(afterBytes),
        unchangedHistory: afterBytes.equals(before), commandRows: rows, U: f.countCalls(), observation, historyObservation };
      save(directory, 'proof.json', proof);
      t.diagnostic(JSON.stringify({ variant, answer, unchangedHistory: proof.unchangedHistory, commandRows: rows.length, U: proof.U,
        nativeSigns: observation.nativeSigns, signGateEntries: observation.signGateEntries,
        hostSpans: historyObservation.spans.filter(span => ['relayHostCheck', 'relayDispatchNotStarted'].includes(span.name)) }));
      // NOOP contrast must fail first on its actual forbidden RECORDED answer.
      assert.equal(answer.status, 'REFUSED', JSON.stringify(answer));
      assert.equal(answer.reason, 'STORAGE_UNAVAILABLE'); assert.equal(answer.written, false);
      assert.deepEqual(afterBytes, before); assert.deepEqual(afterHead, beforeHead); assert.equal(rows.length, 0); assert.equal(f.countCalls(), 0);
      assert.equal(observation.nativeSigns, 1);
      const outer = historyObservation.spans.filter(span => span.name === 'relayHostCheck');
      const inner = historyObservation.spans.filter(span => span.name === 'relayDispatchNotStarted');
      assert.equal(outer.length, 1); assert.equal(inner.length, 1); assert.equal(inner[0].parentId, outer[0].id);
      for (const span of [...outer, ...inner]) {
        assert.equal(span.intentId, f.operationId); assert.equal(span.canonicalHistoryPath, canonical); assert.equal(span.outcome, 'threw');
        assert.notEqual(span.leaveSequence, null); assert.notEqual(span.exitSequence, null);
      }
      assert.deepEqual(historyObservation.errors, []); assert.equal(historyObservation.unknownAttributions, 0);
      assert.equal(historyObservation.pendingEntries, 0); assert.equal(historyObservation.pendingSpans, 0);
      const lockedFaults = observation.fs.filter(event => event.phase === 'after-fault' && !event.ok && event.writerDepth > 0
        && /relayHostCheck/.test(event.stack) && /relayDispatchNotStarted/.test(event.stack)
        && /\/dist\/operations-relay\.js/.test(event.stack) && /\/dist\/outbox-relay\.js/.test(event.stack));
      assert.ok(lockedFaults.length > 0, 'passive native side-file observer saw the actual locked product host fault');
      assert.ok(lockedFaults.some(event => event.error.code === 'ENOENT'), 'native absence error is preserved; Core maps thrown host errors to STORAGE_UNAVAILABLE');
      if (heldRequest) {
        fs.renameSync(heldRequest, originalRequest); heldRequest = undefined;
        setH2AwaitHook(undefined);
        const repeat = await command(input);
        save(directory, 'same-command-restored.json', repeat);
        assert.equal(repeat.status, 'RECORDED', JSON.stringify(repeat)); assert.equal(repeat.written, true);
        assert.equal(repeat.eventId, expectedEventId); assert.equal(rowsFor(f, expectedEventId).length, 1);
        assert.equal(f.state().relays.get(f.operationId).status, 'CANCELLED'); assert.equal(f.countCalls(), 0);
      }
    } finally { await cleanup(); }
  });
}
