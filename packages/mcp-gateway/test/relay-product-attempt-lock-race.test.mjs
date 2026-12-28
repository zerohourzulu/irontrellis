// RCR-TEST-01: the product operator must recheck the actual attempt inside its lock.
// The Gateway creates A, then parks at the existing upstream await before consumption.
// No test-created attempt, fixture host, constructor/module rewrite or product seam is used.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs, { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { syncBuiltinESMExports } from 'node:module';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalEncode, relayCommandRowId } from '@ramex-labs/irontrellis';
import { relayLogDataOf } from '@ramex-labs/irontrellis/adapter';
import { relayCancel, relayHold } from '../dist/operations.js';
import { encodeAnchorVerifyReport } from '../dist/anchor-profile/index.js';
import {
  bindHistoryReadPathForTests, h2Trace, setH2AwaitHook, snapshotHistoryReadsForTests,
  startHistoryReadCaptureForTests, stopHistoryReadCaptureForTests,
} from '../../core/test/support/seams-live.mjs';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';

const SIGN = 'execution/guardedSigner/signHash:1';
const INVOKE = 'execution/localExecutionWithHooks/run/coordinator.invoke:';
const operationsURL = new URL('../dist/operations-relay.js', import.meta.url).href;
const hostURL = new URL('../dist/outbox-relay.js', import.meta.url).href;
const dispatchURL = new URL('../dist/dispatch-files.js', import.meta.url).href;
const lookupURL = new URL('../dist/record-lookup.js', import.meta.url).href;
const readerURL = new URL('../dist/retained-request.js', import.meta.url).href;
const dataURL = new URL('../dist/data.js', import.meta.url).href;
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const deferred = () => { let resolve; const promise = new Promise(yes => { resolve = yes; }); return { promise, resolve }; };
const tick = () => new Promise(resolve => setTimeout(resolve, 10));

async function bounded(promise, label) {
  let timer;
  try {
    return await Promise.race([promise, new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(label)), 8000);
    })]);
  } finally { clearTimeout(timer); }
}
async function entered(door, running, label) {
  return bounded(Promise.race([door.promise, running.then(answer => {
    assert.fail(`${label} settled before gate: ${JSON.stringify(answer)}`);
  })]), `${label} never entered`);
}
async function sent(f) {
  const deadline = Date.now() + 8000;
  while (f.countCalls() !== 1 && Date.now() < deadline) await tick();
  assert.equal(f.countCalls(), 1, 'real upstream call was not observed');
}

// Public Node builtin observation only: delegate exactly once with the original
// receiver/arguments and return the same Stats object or throw the same error.
// No product function, callback, source, import or private state is replaced.
function observeAttempt(path, ledger) {
  const original = Object.getOwnPropertyDescriptor(fs, 'lstatSync');
  const stackLimit = Object.getOwnPropertyDescriptor(Error, 'stackTraceLimit');
  Object.defineProperty(Error, 'stackTraceLimit', { ...stackLimit, value: 100 });
  assert.equal(typeof original?.value, 'function');
  const native = original.value, target = resolve(path);
  function observed(...args) {
    let value, thrown, failed = false;
    try { value = Reflect.apply(native, this, args); }
    catch (error) { failed = true; thrown = error; }
    try {
      const argument = args[0];
      const candidate = typeof argument === 'string' ? resolve(argument)
        : argument instanceof URL ? resolve(fileURLToPath(argument)) : undefined;
      if (candidate === target) {
        const stack = new Error('passive attempt lstat observation').stack ?? '';
        const frames = stack.split('\n').map(line => line.trim());
        const dispatchFrame = frames.findIndex(frame => frame.startsWith('at dispatchStarted (') && frame.includes(dispatchURL));
        const caller = dispatchFrame < 0 ? '' : frames[dispatchFrame + 1] ?? '';
        const has = (name, url) => frames.some(frame => frame.startsWith(`at ${name} (`) && frame.includes(url));
        const inOperatorDecision = has('relayOperatorDecision', operationsURL);
        const inActualHost = has('relayHostCheck', operationsURL) && has('relayDispatchNotStarted', hostURL);
        // The unlocked central discovery still uses dispatchStarted through the resolver.
        // Inside the real locked callback the family reader checks its opened file's identity instead.
        const centralLook = dispatchFrame >= 0 && caller.startsWith('at Object.attemptPresent (') && caller.includes(lookupURL)
          && has('Object.prepare', readerURL);
        const centralMember = has('privateFileRead', dataURL) && has('readMember', lookupURL)
          && has('readLiveFamily', lookupURL);
        const stage = centralLook && inOperatorDecision && !inActualHost
          ? has('relayRowStorage', operationsURL) ? 'operator-row-display'
            : has('relayRequestPresent', operationsURL) ? 'operator-request-confirm' : 'unlocked-operator-precheck'
          : centralMember && inActualHost ? 'product-locked-host' : 'other';
        ledger.attemptReads.push({ stage, presence: !failed ? 'PRESENT' : thrown?.code === 'ENOENT' ? 'ABSENT' : 'UNDETERMINED',
          outcome: failed ? 'THREW' : 'RETURNED', ...(failed ? { errorCode: thrown?.code ?? null } : {}),
          sequence: ++ledger.sequence, caller, stack });
      }
    } catch (error) { ledger.observerErrors.push({ name: error?.name, message: error?.message }); }
    if (failed) throw thrown;
    return value;
  }
  Object.defineProperty(fs, 'lstatSync', { ...original, value: observed });
  syncBuiltinESMExports();
  return () => {
    Object.defineProperty(fs, 'lstatSync', original);
    Object.defineProperty(Error, 'stackTraceLimit', stackLimit);
    syncBuiltinESMExports();
    const restored = Object.getOwnPropertyDescriptor(fs, 'lstatSync');
    assert.deepEqual(restored, original, 'restore the exact native descriptor and function');
  };
}

function snapshot(f, commandId) {
  const bytes = f.historyBytes(), state = f.state();
  const chain = relayLogDataOf(state, { now: Date.now(), intents: [f.operationId] }, f.binding()).relays
    .find(record => record.intentId === f.operationId);
  const commandRowId = relayCommandRowId(f.operationId, commandId);
  return { bytes, summary: { bytes: bytes.length, sha256: sha(bytes), head: { ...state.head },
    chain: { status: chain?.status, dispatchEvidence: chain?.dispatchEvidence, held: chain?.held, seq: chain?.seq },
    commandRowId, commandRows: state.events.filter(event => event.id === commandRowId).length,
    consumed: state.intentConsumptions.has(f.operationId), attempt: existsSync(f.paths().attempt), U: f.countCalls() } };
}
function retain(name, ledger, snapshots, attempt) {
  // Optional evidence has no effect on the test's setup or assertions. With no
  // environment option the existing temporary fixture is cleaned normally.
  const destination = process.env.RCR_TEST01_EVIDENCE;
  if (destination === undefined) return;
  const directory = join(resolve(destination), name);
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  for (const [stage, captured] of Object.entries(snapshots))
    writeFileSync(join(directory, `${stage}.history.jsonl`), captured.bytes, { mode: 0o600, flag: 'wx' });
  if (attempt !== undefined) writeFileSync(join(directory, 'actual-attempt.json'), attempt, { mode: 0o600, flag: 'wx' });
  writeFileSync(join(directory, 'proof.json'), `${JSON.stringify(ledger, null, 2)}\n`, { mode: 0o600, flag: 'wx' });
}

for (const [kind, invoke] of [['cancel', relayCancel], ['hold', relayHold]]) {
  test(`RCR-TEST-01 AT-068: product relay${kind === 'cancel' ? 'Cancel' : 'Hold'} refuses A created after precheck with unchanged H`,
    { timeout: 30000, concurrency: false }, async t => {
      const invokeDoor = deferred(), invokeGate = deferred(), signDoor = deferred(), signGate = deferred();
      const upstreamDoor = deferred(), upstreamGate = deferred(), gates = [invokeGate, signGate, upstreamGate], pending = [];
      const ledger = { mechanism: 'actual Gateway DISPATCH_START then upstream await; no test-created attempt',
        signGate: SIGN, signGateScope: 'Existing H2 await immediately before the native signer invocation; no signer replacement.',
        sequence: 0, order: [], attemptReads: [], observerErrors: [], hookErrors: [], kind };
      let restore, capturing = false, gatewaySettled = false, commandSettled = false;
      let signArmed = false, invokeParked = false, upstreamParked = false;
      // Register first so all owned work drains before the shared fixture deletes
      // directories or closes resources, including when an answer assertion fails.
      t.after(async () => {
        for (const gate of gates) gate.resolve();
        try { await bounded(Promise.allSettled(pending), 'owned work did not drain'); }
        finally {
          setH2AwaitHook(undefined);
          try { if (capturing) stopHistoryReadCaptureForTests(); }
          finally { restore?.(); }
        }
      });
      const f = await relayStorageFixture(t, { label: `product-attempt-lock-${kind}` });
      const operator = await f.installOperator();
      await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session,
        operatorSession: operator.session, reason: 'product-attempt-lock-race' });
      const commandId = `attempt-after-sign-${kind}`, snapshots = {};
      let attemptBytes;
      restore = observeAttempt(f.paths().attempt, ledger);
      setH2AwaitHook(name => {
        if (name === 'gateway/await-018') {
          try {
            const report = f.report(), encoded = encodeAnchorVerifyReport(canonicalEncode(report));
            const path = join(f.anchoring.reportDirectory, `${encoded.reportDigest.slice(2)}.json`);
            if (!existsSync(path)) f.persist(report);
            else if (readFileSync(path, 'utf8') !== encoded.canonicalText) throw new Error('offline report bytes changed');
          } catch (error) { ledger.hookErrors.push({ name: error?.name, message: error?.message }); throw error; }
        }
        if (name.startsWith(INVOKE) && !invokeParked) {
          invokeParked = true; ledger.order.push({ event: 'gateway-before-V1', sequence: ++ledger.sequence });
          invokeDoor.resolve(); return invokeGate.promise;
        }
        if (name === SIGN && signArmed) {
          signArmed = false; ledger.order.push({ event: 'operator-SIGN-await', sequence: ++ledger.sequence });
          signDoor.resolve(); return signGate.promise;
        }
        if (name === 'upstream' && !upstreamParked) {
          upstreamParked = true; ledger.order.push({ event: 'gateway-upstream-after-dispatch-start', sequence: ++ledger.sequence });
          upstreamDoor.resolve(); return upstreamGate.promise;
        }
      });
      const gateway = await f.open({ relay: { expiresAfterMs: 60_000 } });
      h2Trace.length = 0;
      const running = gateway.run('create_incident_ticket', relayTitle).then(answer => { gatewaySettled = true; return answer; });
      pending.push(running);
      try {
        await entered(invokeDoor, running, 'actual Gateway before V1');
        assert.equal(f.state().relays.get(f.operationId).status, 'ANCHORED');
        assert.equal(existsSync(f.paths().attempt), false); assert.equal(f.countCalls(), 0);
        bindHistoryReadPathForTests(f.local.historyFile, f.local.historyFile);
        startHistoryReadCaptureForTests(); capturing = true;
        signArmed = true;
        const commanding = invoke({ configFile: f.configFile, operationId: f.operationId, commandId,
          operatorSession: operator.session, operatorKey: operator.keyFile, reason: 'product-attempt-lock-race' })
          .then(answer => { commandSettled = true; return answer; });
        pending.push(commanding);
        await entered(signDoor, commanding, 'actual operator SIGN stage');
        snapshots.sign = snapshot(f, commandId);
        const beforeChecks = ledger.attemptReads.filter(read => read.stage === 'unlocked-operator-precheck');
        assert.deepEqual(beforeChecks.map(read => read.presence), ['ABSENT'], 'the actual product precheck passed once');
        assert.equal(ledger.attemptReads.some(read => read.stage === 'product-locked-host'), false);
        assert.equal(commandSettled, false); assert.equal(snapshots.sign.summary.attempt, false);
        assert.equal(snapshots.sign.summary.consumed, false); assert.equal(snapshots.sign.summary.commandRows, 0);
        invokeGate.resolve();
        await entered(upstreamDoor, running, 'Gateway upstream after DISPATCH_START');
        await sent(f);
        snapshots.attemptGate = snapshot(f, commandId);
        attemptBytes = readFileSync(f.paths().attempt);
        assert.equal(JSON.parse(attemptBytes).version, 'irontrellis-mcp-attempt/1');
        assert.equal(snapshots.attemptGate.summary.attempt, true); assert.equal(snapshots.attemptGate.summary.U, 1);
        assert.deepEqual(snapshots.attemptGate.bytes, snapshots.sign.bytes, 'real attempt creation moved no signed history bytes');
        assert.deepEqual(snapshots.attemptGate.summary.head, snapshots.sign.summary.head, 'same captured prefix since SIGN');
        assert.equal(snapshots.attemptGate.summary.consumed, false);
        assert.equal(snapshots.attemptGate.summary.chain.dispatchEvidence, false, 'history has no dispatch evidence to refuse the command');
        assert.equal(gatewaySettled, false); assert.equal(commandSettled, false);
        assert.equal(h2Trace.filter(entry => entry.kind === 'DISPATCH_START').length, 1);
        assert.equal(h2Trace.some(entry => entry.kind === 'UPSTREAM_RETURN' || entry.kind === 'VALIDATE' && entry.name === 'V2'), false);
        ledger.order.push({ event: 'operator-SIGN-released', sequence: ++ledger.sequence });
        signGate.resolve();
        const answer = await bounded(commanding, 'product operator did not answer');
        snapshots.command = snapshot(f, commandId);
        ledger.answer = answer;
        ledger.hostObservation = snapshotHistoryReadsForTests();
        ledger.traceWhileGatewayStillParked = h2Trace.slice();
        ledger.gates = { invokeParked, upstreamParked, gatewaySettled, commandSettled };
        // First correction-removed oracle is the actual answer, before host/read
        // or no-append assertions can turn a product bypass into a setup failure.
        assert.equal(answer.status, 'REFUSED', JSON.stringify(answer));
        assert.equal(answer.reason, 'DISPATCH_STARTED', JSON.stringify(answer));
        assert.equal(answer.written, false);
        assert.deepEqual(snapshots.command.bytes, snapshots.sign.bytes, 'refusal appended no command or other history row');
        assert.deepEqual(snapshots.command.summary.head, snapshots.sign.summary.head);
        assert.equal(snapshots.command.summary.commandRows, 0); assert.equal(snapshots.command.summary.consumed, false);
        assert.equal(gatewaySettled, false, 'consumption is still held behind the upstream gate');
        assert.deepEqual(ledger.attemptReads.filter(read => read.stage === 'unlocked-operator-precheck').map(read => read.presence), ['ABSENT']);
        assert.deepEqual(ledger.attemptReads.filter(read => read.stage === 'product-locked-host').map(read => read.presence), ['PRESENT']);
        const hostSpans = ledger.hostObservation.spans.filter(span => ['relayHostCheck', 'relayDispatchNotStarted'].includes(span.name));
        assert.deepEqual(hostSpans.map(span => span.name).sort(), ['relayDispatchNotStarted', 'relayHostCheck']);
        assert.ok(hostSpans.every(span => span.intentId === f.operationId && span.outcome === 'returned' && span.exitSequence !== null));
        assert.deepEqual(ledger.observerErrors, []); assert.deepEqual(ledger.hookErrors, []);
        assert.deepEqual(readFileSync(f.paths().attempt), attemptBytes, 'the real attempt remains unchanged throughout the refusal');
      } finally {
        ledger.snapshots = Object.fromEntries(Object.entries(snapshots).map(([stage, captured]) => [stage, captured.summary]));
        ledger.gatesAtBodyExit = { gatewaySettled, commandSettled };
        t.diagnostic(JSON.stringify({ kind, answer: ledger.answer, snapshots: ledger.snapshots,
          attemptChecks: ledger.attemptReads.filter(read => read.stage !== 'other').map(({ stage, presence }) => ({ stage, presence })),
          order: ledger.order, gates: ledger.gatesAtBodyExit }));
        retain(kind, ledger, snapshots, attemptBytes);
      }
    });
}
