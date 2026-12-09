// AT-087 full native workload. Opt-in source preparation; no job allocation is implied.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { appendFileSync, existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { isAbsolute, join } from 'node:path';
import { capacityOf, generateKeyPair, signHashWith } from '@ramex-labs/irontrellis';
import { createGateway } from '../dist/gateway.js';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';

const CLOSED = 5000, OPEN = 4200, BOUND = 4096, EXPIRES_AFTER_MS = 1000;
const MAX_EVENTS = 131072, EXPECTED_SETUP_EVENTS = 20;
const WALL_MS = 150 * 60_000, SAMPLED_RSS_GUARD = 8 * 1024 ** 3, DISK_GUARD = 2 * 1024 ** 3;
const OPT_IN = 'RUN-5000-CLOSED-4200-OPEN';
const ENABLED = process.env.IRONTRELLIS_AT087_FULL9200 === OPT_IN;
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const moduleFile = name => new URL(`../dist/${name}.js`, import.meta.url);

// Read emitted source; do not rewrite it or introduce a product accessor.
function site(url, needle, { from, until } = {}) {
  const bytes = readFileSync(url), source = bytes.toString();
  const begin = from === undefined ? 0 : source.indexOf(from);
  const end = until === undefined ? source.length : source.indexOf(until, begin);
  assert.ok(begin >= 0 && end > begin, `missing source scope in ${url}`);
  const offset = source.indexOf(needle, begin);
  assert.ok(offset >= begin && offset < end, `missing callsite ${needle}`);
  assert.equal(source.indexOf(needle, offset + 1) < end && source.indexOf(needle, offset + 1) >= 0, false,
    `ambiguous callsite ${needle}`);
  const prefix = source.slice(0, offset), line = prefix.split('\n').length;
  const column = offset - prefix.lastIndexOf('\n');
  return { url: url.href, file: fileURLToPath(url), sha256: sha(bytes), needle, line,
    firstColumn: column, lastColumn: column + needle.length - 1 };
}
function framesOf(stack) {
  return stack.split('\n').flatMap(text => {
    const match = /(file:\/\/[^\n)]+):(\d+):(\d+)\)?$/.exec(text.trim());
    return match === null ? [] : [{ text, url: match[1], line: Number(match[2]), column: Number(match[3]) }];
  });
}
function matches(frame, expected) {
  return frame.url === expected.url && frame.line === expected.line &&
    frame.column >= expected.firstColumn && frame.column <= expected.lastColumn;
}

/** Passive observation: each call delegates to the saved native function once.
 * The observer never sets/deletes/clears the captured map. No product seam,
 * module loader, source rewrite or Map constructor replacement is involved. */
function passiveReasonsObserver(current) {
  const descriptors = Object.fromEntries(['get', 'set', 'delete'].map(name =>
    [name, Object.getOwnPropertyDescriptor(Map.prototype, name)]));
  const sizeOf = Object.getOwnPropertyDescriptor(Map.prototype, 'size').get;
  const sites = {
    rememberGet: site(moduleFile('outbox-relay'), 'entries.get(intentId)',
      { from: 'remember(intentId, reason)', until: 'forget(intentId)' }),
    progress: site(moduleFile('gateway'), 'relay.live.remember(context.intentId, reason)'),
    wait: site(moduleFile('anchor-barrier'), 'onProgress?.("DELAYED")'),
  };
  assert.ok(Error.stackTraceLimit >= 10, 'precise attribution needs the normal stack depth');
  let target, busy = false, installed = false, error, control;
  const samples = [], rejected = [], capture = {};
  let candidateCalls = 0;
  function observe(name, receiver, args, result) {
    if (busy) return;
    busy = true;
    try {
      if (target === undefined) {
        if (name !== 'get' || typeof args[0] !== 'string' || !/^mcp-call:[0-9a-f]{64}$/.test(args[0])) return;
        candidateCalls++;
        const stack = new Error('AT087_CACHE_ATTRIBUTION').stack, frames = framesOf(stack);
        const a = frames.findIndex(frame => matches(frame, sites.rememberGet));
        const b = frames.findIndex(frame => matches(frame, sites.progress));
        const c = frames.findIndex(frame => matches(frame, sites.wait));
        if (!(a >= 0 && a < b && b < c)) { if (rejected.length < 4) rejected.push(stack); return; }
        target = receiver;
        Object.assign(capture, { stack, firstKey: args[0], initialSize: Reflect.apply(sizeOf, target, []),
          initialResultWasUndefined: result === undefined });
      }
      if (receiver !== target) return;
      const size = Reflect.apply(sizeOf, target, []), run = current();
      samples.push({ method: name, key: args[0], size, result: name === 'delete' ? result : undefined,
        phase: run?.phase, index: run?.index });
      if (name === 'set') {
        const value = args[1];
        assert.deepEqual(Object.keys(value).sort(), ['liveReason', 'liveReasonAt']);
        assert.equal(Object.isFrozen(value), true);
        assert.equal(value.liveReason, 'DELAYED');
        assert.ok(Number.isSafeInteger(value.liveReasonAt));
        assert.ok(run !== undefined, 'a cache insertion belongs to a real active run');
        assert.equal(run.progress, undefined, 'one actual zero-duration wait progress per call');
        run.progress = { intentId: args[0], ...value, size };
      }
    } catch (caught) { error ??= caught; }
    finally { busy = false; }
  }
  const wrappers = {
    get(key) {
      const result = Reflect.apply(descriptors.get.value, this, arguments);
      observe('get', this, arguments, result);
      return result;
    },
    set(key, value) {
      const result = Reflect.apply(descriptors.set.value, this, arguments);
      observe('set', this, arguments, result);
      return result;
    },
    delete(key) {
      const result = Reflect.apply(descriptors.delete.value, this, arguments);
      observe('delete', this, arguments, result);
      return result;
    },
  };
  return {
    install() {
      assert.equal(installed, false);
      for (const name of ['get', 'set', 'delete']) Object.defineProperty(Map.prototype, name,
        { ...descriptors[name], value: wrappers[name] });
      installed = true;
    },
    restore() {
      if (installed) for (const name of ['get', 'set', 'delete']) Object.defineProperty(Map.prototype, name, descriptors[name]);
      installed = false;
      for (const name of ['get', 'set', 'delete']) assert.deepEqual(Object.getOwnPropertyDescriptor(Map.prototype, name), descriptors[name]);
    },
    checkpoint() { assert.equal(error, undefined); assert.ok(target !== undefined, 'exact actual cache callsite must be captured'); },
    size() { assert.ok(target !== undefined); return Reflect.apply(sizeOf, target, []); },
    read(key) { return Reflect.apply(descriptors.get.value, target, [key]); },
    proof() { return { sites, capture, candidateCalls, rejected, samples, control,
      savedNativeMethods: Object.fromEntries(['get', 'set', 'delete'].map(name => [name, {
        name: descriptors[name].value.name, length: descriptors[name].value.length,
        writable: descriptors[name].writable, enumerable: descriptors[name].enumerable,
        configurable: descriptors[name].configurable,
        source: Function.prototype.toString.call(descriptors[name].value),
        currentlyRestored: Object.getOwnPropertyDescriptor(Map.prototype, name).value === descriptors[name].value,
      }])),
      bookkeepingError: error === undefined ? null : { name: error.name, message: error.message, stack: error.stack },
      installed, nativeDelegation: 'one Reflect.apply(original, originalThis, originalArguments); return original result; native throw propagates unchanged' }; },
    delegationControl() {
      // Unrelated scratch receiver checks wrapper semantics, not cache coverage.
      const scratch = new Map(), value = Object.freeze({ marker: 'observer-control' });
      assert.equal(Map.prototype.set.call(scratch, 'control', value), scratch);
      assert.equal(Map.prototype.get.call(scratch, 'control'), value);
      assert.equal(Map.prototype.delete.call(scratch, 'control'), true);
      assert.equal(Map.prototype.delete.call(scratch, 'control'), false);
      const errors = [];
      for (const name of ['get', 'set', 'delete']) {
        let nativeError, wrappedError;
        try { Reflect.apply(descriptors[name].value, {}, ['control', value]); } catch (caught) { nativeError = caught; }
        try { Reflect.apply(Map.prototype[name], {}, ['control', value]); } catch (caught) { wrappedError = caught; }
        assert.equal(wrappedError?.constructor, nativeError?.constructor);
        assert.equal(wrappedError?.message, nativeError?.message);
        errors.push({ method: name, nativeName: nativeError.name, wrappedName: wrappedError.name,
          nativeMessage: nativeError.message, wrappedMessage: wrappedError.message });
      }
      control = { unrelatedReceiverOnly: true, setReturnedExactReceiver: true, getReturnedExactValue: true,
        deleteResults: [true, false], errors,
        errorBoundary: 'Independent native/wrapped calls verify class/message; unchanged exception identity follows from the uncaught original Reflect.apply in each wrapper.' };
    },
  };
}


function directoryBytes(directory) {
  let bytes = 0;
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const path = join(directory, entry.name);
    bytes += entry.isDirectory() ? directoryBytes(path) : lstatSync(path).size;
  }
  return bytes;
}

test('AT-087 full9200 opt-in: 5000 real waits close then 4200 stay open on one native cache', {
  skip: ENABLED ? false : `opt-in full run (IRONTRELLIS_AT087_FULL9200=${OPT_IN}, up to 150 minutes): runs at the final head in skips-01 PLAN.md run S (receipt scale/at087-full9200/)`,
  timeout: WALL_MS,
}, async t => {
  const artifactDirectory = process.env.RELAY_WAIT087_EVIDENCE;
  assert.ok(typeof artifactDirectory === 'string' && isAbsolute(artifactDirectory), 'full run needs an explicit absolute evidence directory');
  assert.ok((process.env.NODE_OPTIONS ?? '').split(/\s+/).includes('--max-old-space-size=6144'), 'reviewed full-run heap configuration is required');
  mkdirSync(artifactDirectory, { recursive: true });
  const progressFile = join(artifactDirectory, 'progress.jsonl');
  writeFileSync(progressFile, '', { flag: 'wx' });
  const started = performance.now(), calls = [], checkpoints = [], capacityReports = [], teardownFailures = [];
  const builtBytes = directoryBytes(fileURLToPath(new URL('../dist', import.meta.url))) +
    directoryBytes(fileURLToPath(new URL('../../core/dist', import.meta.url)));
  let f, tick = Date.now(), active, gateway, observer, passed = false, failure;
  let setupEventCount, initialRunTick, finalHead, finalTypeCounts, nativeDeletionProof, activeAnswer, partialActiveCall;
  const readClock = () => {
    if (active?.phase === 'closed' && active.progress !== undefined) {
      tick = Math.max(tick, active.startTick + EXPIRES_AFTER_MS + 1);
      active.clockAdvancedOnRead = true;
    }
    return tick;
  };
  const checkpoint = label => {
    const sample = { label, completed: calls.length, closed: Math.min(calls.length, CLOSED),
      open: Math.max(0, calls.length - CLOSED), elapsedMs: performance.now() - started,
      logicalTime: tick, cacheSize: observer?.size() ?? null,
      rss: process.memoryUsage().rss,
      sampledOwnedDiskBytes: builtBytes + (f === undefined ? 0 : directoryBytes(f.directory)) + directoryBytes(artifactDirectory) };
    checkpoints.push(sample); appendFileSync(progressFile, JSON.stringify(sample) + '\n');
    assert.ok(sample.elapsedMs < WALL_MS, 'owned full test exceeded reviewed wall bound');
    assert.ok(sample.rss <= SAMPLED_RSS_GUARD, 'sampled test-worker RSS exceeded reviewed guard');
    assert.ok(sample.sampledOwnedDiskBytes <= DISK_GUARD, 'sampled owned fixture/evidence/dist bytes exceeded disk guard');
    return sample;
  };
  const recordCapacity = (label, state, closed, open) => {
    const report = capacityOf(state), physical = setupEventCount + closed * 4 + open * 3;
    const reserved = (closed + open) * 10, used = physical + reserved;
    assert.equal(state.events[0].data.capacity.maxEvents, MAX_EVENTS, 'actual signed genesis capacity');
    assert.equal(state.genesis.capacity.maxEvents, MAX_EVENTS);
    assert.equal(report.maxEvents, MAX_EVENTS);
    assert.equal(report.eventCount, state.events.length);
    assert.equal(report.eventCount, physical);
    assert.equal(report.lifecycleReserved, reserved);
    assert.equal(report.dutyReserved, 0);
    assert.equal(report.declaredJobs, closed + open);
    assert.equal(report.remainingPhysicalEvents, MAX_EVENTS - physical);
    assert.equal(report.mode, 'OPEN'); assert.equal(report.reserved, false); assert.equal(report.canDeclareJob, true);
    assert.equal(report.maxStateRecords, null, 'no state-record override');
    assert.ok(report.stateRecords < report.reserveThresholds.stateRecords);
    assert.ok(report.fileBytes < report.reserveThresholds.fileBytes);
    assert.ok(used < MAX_EVENTS);
    const observation = { label, head: state.head, report, actualCapacityUnits: used, freeCapacityUnits: MAX_EVENTS - used };
    capacityReports.push(observation); return observation;
  };
  try {
    f = await relayStorageFixture(t, { label: 'wait087-full9200-opt-in', setupOptions: { maxEvents: MAX_EVENTS } });
    const operator = await f.installOperator(), actor = generateKeyPair('ed25519', 'wait087-full-actor');
    const session = 'wait087:full:actor:1', role = 'wait087-full-role', tenure = 'wait087:full:shift:1';
    await f.owner.createAgent({ id: 'wait087-full-worker' });
    await f.owner.createRole({ id: role });
    await f.owner.admitRuntime({ agent: 'wait087-full-worker', session, epoch: 1, key: 'key:wait087-full-worker',
      credential: actor.credential, expiresAt: tick + 86_400_000 });
    await f.owner.appoint({ agent: 'wait087-full-worker', role, tenure, number: 1 });
    await f.owner.grant({ id: 'wait087-full-write', to: 'wait087-full-worker', actions: ['create-ticket', 'inspect-operation'],
      resources: ['queue:incident'], expiresAt: tick + 86_400_000 });
    await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'wait087-full9200' });
    const setup = f.state();
    tick = Math.max(tick, setup.head.canonicalTime);
    initialRunTick = tick;
    setupEventCount = setup.events.length;
    assert.equal(setupEventCount, EXPECTED_SETUP_EVENTS, 'actual setup must match reviewed capacity budget');
    for (const admittedSession of [session, operator.session, f.connectorSigner.session])
      assert.ok(setup.runtimeSessions.get(admittedSession).expiresAt > tick + CLOSED * (EXPIRES_AFTER_MS + 1));
    recordCapacity('setup', setup, 0, 0);
    const job = f.config.operations[1];
    const options = { mode: 'per-call', recordCalls: true,
      tools: [{ name: job.name, upstream: job.upstream, tool: job.tool, action: job.action,
        resource: job.resource, approval: job.approval }],
      local: { ...f.local, session, signHash: signHashWith(actor), now: readClock },
      upstreams: f.config.upstreams, storage: f.config.storage,
      storageId: f.config.storageId, storageSlot: f.config.storageSlot,
      role, tenure, connectorSigner: f.connectorSigner,
      anchoring: { ...f.anchoring, waitMs: 0 }, relay: { expiresAfterMs: EXPIRES_AFTER_MS } };
    assert.equal(Object.hasOwn(options, 'operations'), false);
    gateway = await createGateway(options); assert.equal(gateway.mode, 'per-call');
    observer = passiveReasonsObserver(() => active); observer.install(); observer.delegationControl();
    // Resource checkpoints start only after actual progress has captured the cache.
    for (const [phase, count] of [['closed', CLOSED], ['open', OPEN]]) {
      for (let index = 0; index < count; index++) {
        assert.ok(performance.now() - started < WALL_MS, 'deadline reached before starting the next owned call');
        active = { phase, index, startTick: tick };
        activeAnswer = undefined;
        const result = await gateway.run(job.name, relayTitle);
        activeAnswer = result;
        assert.ok(performance.now() - started < WALL_MS, 'owned call returned after the planning deadline');
        observer.checkpoint();
        assert.equal(result.operationId, active.progress?.intentId);
        assert.equal(result.reason, phase === 'closed' ? 'ANCHOR_EXPIRED' : 'DELAYED');
        assert.equal(result.status, 'NOT_DISPATCHED'); assert.equal(result.dispatchPerformed, false); assert.equal(result.recorded, true);
        assert.equal(existsSync(f.paths(result.operationId).attempt), false); assert.equal(f.countCalls(), 0);
        assert.equal(observer.size(), phase === 'closed' ? 0 : Math.min(index + 1, BOUND));
        assert.equal(active.clockAdvancedOnRead === true, phase === 'closed');
        calls.push({ ...active, result, cacheSizeAfter: observer.size() }); active = undefined; activeAnswer = undefined;
        if (calls.length % 100 === 0) checkpoint(`${phase}:${index + 1}`);
      }
      if (phase === 'closed') {
        assert.equal(observer.size(), 0);
        const closedState = f.state();
        recordCapacity('closed5000', closedState, CLOSED, 0);
        assert.equal(closedState.relays.size, CLOSED);
        for (const call of calls) assert.equal(closedState.relays.get(call.result.operationId).status, 'EXPIRED');
      }
      checkpoint(`${phase}:boundary`);
    }
    assert.equal(calls.length, CLOSED + OPEN);
    assert.equal(tick - initialRunTick, 5_005_000, 'exact monotonic logical clock advancement');
    assert.equal(new Set(calls.map(call => call.result.operationId)).size, CLOSED + OPEN);
    const state = f.state();
    finalHead = { ...state.head };
    const finalCapacity = recordCapacity('final9200', state, CLOSED, OPEN);
    assert.equal(finalCapacity.report.eventCount, 32620);
    assert.equal(finalCapacity.report.lifecycleReserved, 92000);
    assert.equal(finalCapacity.actualCapacityUnits, 124620); assert.equal(finalCapacity.freeCapacityUnits, 6452);
    assert.equal(state.intentAdmissions.size, CLOSED + OPEN); assert.equal(state.relays.size, CLOSED + OPEN);
    finalTypeCounts = Object.create(null);
    for (const event of state.events) finalTypeCounts[event.type] = (finalTypeCounts[event.type] ?? 0) + 1;
    assert.equal(finalTypeCounts.RELAY_INTENT_RECORDED, CLOSED + OPEN);
    assert.equal(finalTypeCounts.RELAY_COMPENSATION_RECORDED, CLOSED);
    assert.equal(finalTypeCounts.RELAY_RESULT_RECORDED ?? 0, 0);
    assert.equal(finalTypeCounts.TRANSACTION_INTENT_CONSUMED ?? 0, 0);
    for (const [index, call] of calls.entries()) {
      const id = call.result.operationId, row = state.relays.get(id);
      assert.equal(row.status, call.phase === 'closed' ? 'EXPIRED' : 'PENDING');
      assert.equal(row.expiresAt, call.startTick + EXPIRES_AFTER_MS);
      const shouldRemain = call.phase === 'open' && index - CLOSED >= OPEN - BOUND;
      assert.equal(observer.read(id)?.liveReason, shouldRemain ? 'DELAYED' : undefined,
        shouldRemain ? 'each last4096 live reason remains' : 'closed or oldest104 evicted');
    }
    assert.equal(observer.size(), BOUND);
    const proof = observer.proof();
    assert.equal(proof.capture.initialSize, 0); assert.equal(proof.capture.initialResultWasUndefined, true);
    const nativeCounts = { get: 0, set: 0, delete: 0 }, closedForgets = [], openEvictions = [];
    let maximumSize = 0;
    // One pass ties successful native deletes to real per-key closure/eviction,
    // in addition to per-call size and final membership assertions above.
    for (const sample of proof.samples) {
      nativeCounts[sample.method]++;
      assert.ok(sample.size >= 0 && sample.size <= BOUND);
      maximumSize = Math.max(maximumSize, sample.size);
      if (sample.method !== 'delete' || sample.result !== true) continue;
      if (sample.phase === 'closed') {
        const ordinal = closedForgets.length;
        assert.equal(sample.key, calls[ordinal].result.operationId);
        assert.equal(sample.index, ordinal); assert.equal(sample.size, 0);
        closedForgets.push({ key: sample.key, index: sample.index, size: sample.size });
      } else {
        const ordinal = openEvictions.length;
        assert.equal(sample.phase, 'open');
        assert.equal(sample.key, calls[CLOSED + ordinal].result.operationId);
        assert.equal(sample.index, BOUND + ordinal); assert.equal(sample.size, BOUND - 1);
        openEvictions.push({ key: sample.key, index: sample.index, size: sample.size });
      }
    }
    assert.deepEqual(nativeCounts, { get: 9200, set: 9200, delete: 14304 });
    assert.equal(closedForgets.length, CLOSED); assert.equal(openEvictions.length, OPEN - BOUND);
    assert.equal(maximumSize, BOUND);
    nativeDeletionProof = { nativeCounts, maximumSize, closedForgets, openEvictions };
    checkpoint('final:validated'); passed = true;
  } catch (caught) {
    partialActiveCall = active === undefined ? null : { ...active, returnedAnswer: activeAnswer ?? null };
    failure = { name: caught.name, message: caught.message, stack: caught.stack }; throw caught;
  }
  finally {
    active = undefined;
    try { await gateway?.close(); } catch (caught) { teardownFailures.push(caught); }
    try { observer?.restore(); } catch (caught) { teardownFailures.push(caught); }
    const history = f === undefined ? null : f.historyBytes();
    const proof = { status: passed && teardownFailures.length === 0 ? 'PASS_NATIVE_FULL9200_ONLY' : 'FAIL_OR_SETUP', failure: failure ?? null,
      teardownFailures: teardownFailures.map(caught => ({ name: caught.name, message: caught.message, stack: caught.stack })),
      counts: { closed: CLOSED, open: OPEN, completed: calls.length }, calls, partialActiveCall: partialActiveCall ?? null,
      logicalClock: { initialRunTick: initialRunTick ?? null, finalTick: tick,
        advancedMs: initialRunTick === undefined ? null : tick - initialRunTick },
      capacityReports, checkpoints, nativeDeletionProof: nativeDeletionProof ?? null,
      observer: observer?.proof() ?? null, U: f?.countCalls() ?? null, finalHead: finalHead ?? null, eventTypeCounts: finalTypeCounts ?? null,
      history: history === null ? null : { sha256: sha(history), bytes: history.length },
      configuredBounds: { heapMiB: 6144, sampledWorkerRssGuard: SAMPLED_RSS_GUARD, ownedDiskGuard: DISK_GUARD, wallMs: WALL_MS },
      resourceQualification: 'Checkpoints sample only this test worker RSS and owned fixture/evidence/dist bytes, not a true peak, aggregate process tree RSS or guaranteed ceiling. Elapsed time is checked before and after each awaited call; a running call or cooperative cleanup may overshoot the planning deadline.',
      sourceFiles: ['outbox-relay', 'gateway', 'anchor-barrier'].map(name => {
        const url = moduleFile(name), bytes = readFileSync(url);
        return { url: url.href, file: fileURLToPath(url), sha256: sha(bytes), bytes: bytes.length };
      }), VM: 'NOT_RUN; native result does not qualify required VM portion' };
    const proofBeforePersistence = JSON.stringify(proof, null, 2) + '\n';
    const ownedBeforePersistence = builtBytes + (f === undefined ? 0 : directoryBytes(f.directory)) + directoryBytes(artifactDirectory);
    const metadataSlack = 65536;
    const projectedOwnedBytes = ownedBeforePersistence + (history?.length ?? 0) + Buffer.byteLength(proofBeforePersistence) + metadataSlack;
    proof.finalPersistence = { sampledOwnedBeforeBytes: ownedBeforePersistence, historyCopyBytes: history?.length ?? 0,
      proofBytesBeforeThisMetadata: Buffer.byteLength(proofBeforePersistence), metadataSlack, projectedOwnedBytes,
      qualification: 'Projection covers this history/proof write at this observation, not an OS disk quota or unrelated writers.' };
    if (projectedOwnedBytes > DISK_GUARD) {
      const refusal = { status: 'FAIL_FINAL_PERSISTENCE_RESERVE', completed: calls.length, finalHead: proof.finalHead,
        history: proof.history, projectedOwnedBytes, diskGuard: DISK_GUARD,
        rawHistoryAndFullProofNotCopied: true, limitation: 'Original fixture cleanup still runs; no byte recovery or native qualification claimed.' };
      const text = JSON.stringify(refusal, null, 2) + '\n';
      if (ownedBeforePersistence + Buffer.byteLength(text) <= DISK_GUARD)
        writeFileSync(join(artifactDirectory, 'persistence-refusal.json'), text, { flag: 'wx' });
      t.diagnostic(JSON.stringify(refusal));
      if (failure === undefined) throw new Error('AT087 final history/proof persistence exceeds reviewed owned disk reserve');
      // Preserve an original native/call failure if retention also cannot fit.
    } else {
      const proofText = JSON.stringify(proof, null, 2) + '\n';
      assert.ok(Buffer.byteLength(proofText) <= Buffer.byteLength(proofBeforePersistence) + metadataSlack);
      if (history !== null) writeFileSync(join(artifactDirectory, 'fixture-history.jsonl'), history, { flag: 'wx' });
      writeFileSync(join(artifactDirectory, 'full9200-proof.json'), proofText, { flag: 'wx' });
    }
    t.diagnostic(JSON.stringify({ status: proof.status, completed: calls.length, U: proof.U,
      nativeMethodsRestored: proof.observer === null ? null : proof.observer.installed === false,
      finalHead: proof.finalHead, history: proof.history, VM: proof.VM }));
    if (failure === undefined && teardownFailures.length > 0) throw new AggregateError(teardownFailures, 'AT087 full9200 teardown');
  }
});
