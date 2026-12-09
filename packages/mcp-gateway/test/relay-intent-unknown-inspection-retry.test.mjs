// AT099(a) standalone native component. Unlike AT107(a), no operator command
// intervenes. Real INTENT append uncertainty, public inspector read fault,
// then the same ordinary Gateway job retries and sends once.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import { createHash } from 'node:crypto';
import { basename, dirname, join } from 'node:path';
import { h2AwaitHook, h2Trace, setH2AwaitHook, STORE_CUT } from '../../core/test/support/seams-live.mjs';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';

const hash = value => createHash('sha256').update(value).digest('hex');
const relayRows = f => f.state().events.filter(event => event.data.intentId === f.operationId && event.type.startsWith('RELAY_'));

function inspectorReadFault(history, signs, observations) {
  const names = ['openSync', 'readSync', 'readFileSync', 'closeSync'];
  const descriptors = Object.fromEntries(names.map(name => [name, Object.getOwnPropertyDescriptor(fs, name)]));
  const original = Object.fromEntries(names.map(name => [name, descriptors[name].value]));
  const paths = new Map(); let armed = false, restored = false;
  const beforeRead = (path, method) => {
    if (!armed) return;
    const priorLimit = Error.stackTraceLimit; let stack;
    try { Error.stackTraceLimit = 64; stack = new Error('AT099(a) SIGN-free read fault scope').stack; }
    finally { Error.stackTraceLimit = priorLimit; }
    if (!stack?.includes('inspectRelayLog')) return;
    if (path !== undefined && !(typeof path === 'string' && (path === history || path.startsWith(history + '.state') || path === history + '.head'))) return;
    observations.push({ method, pathKnown: path !== undefined, ...(path === undefined ? {} : { path }), signs: signs(), stack });
    throw Object.assign(new Error('AT099(a) synthetic public inspector read unavailable'), { code: 'EIO' });
  };
  fs.openSync = (path, ...args) => { beforeRead(path, 'openSync'); const fd = Reflect.apply(original.openSync, fs, [path, ...args]); paths.set(fd, path); return fd; };
  fs.readSync = (fd, ...args) => { beforeRead(paths.get(fd), 'readSync'); return Reflect.apply(original.readSync, fs, [fd, ...args]); };
  fs.readFileSync = (path, ...args) => { beforeRead(typeof path === 'number' ? paths.get(path) : path, 'readFileSync'); return Reflect.apply(original.readFileSync, fs, [path, ...args]); };
  fs.closeSync = (fd, ...args) => { paths.delete(fd); return Reflect.apply(original.closeSync, fs, [fd, ...args]); };
  syncBuiltinESMExports();
  return { arm() { armed = true; }, restore() {
    armed = false;
    if (!restored) { for (const name of names) Object.defineProperty(fs, name, descriptors[name]); syncBuiltinESMExports(); restored = true; }
    return names.every(name => Object.getOwnPropertyDescriptor(fs, name).value === descriptors[name].value);
  } };
}

test('AT099(a): landed INTENT remains UNKNOWN when inspection fails; standalone same-intent retry writes no duplicate', { timeout: 45_000 }, async t => {
  const output = process.env.RELAY_099A_EVIDENCE, previousAwait = h2AwaitHook, previousCut = STORE_CUT.hook;
  const ledger = { component: 'local:AT-099:gap:AT-099-G01', scope: 'Native standalone(a), no intervening cancel/hold/release/reschedule; no VM/wholeAT claim.', snapshots: [], readFaults: [] };
  let f, gateway, fault, signs = 0, cutCount = 0, reports = 0, ready = false;
  const save = (name, bytes) => { if (output !== undefined) { fs.mkdirSync(output, { recursive: true }); fs.writeFileSync(join(output, name), bytes); } };
  const json = (name, value) => save(name, JSON.stringify(value, null, 2) + '\n');
  const snapshot = label => {
    const history = f.historyBytes(), state = f.state();
    ledger.snapshots.push({ label, signs, providerCalls: f.countCalls(), historyBytes: history.length, historySHA256: hash(history),
      head: state.head, relay: state.relays.get(f.operationId) ?? null, attemptPresent: fs.existsSync(f.paths().attempt),
      barrierPresent: fs.existsSync(f.paths().barrier), consumptionPresent: state.intentConsumptions.has(f.operationId) });
    save(`${label}.history.jsonl`, history);
  };
  t.after(async () => {
    ledger.nativeDescriptorsRestored = fault?.restore() ?? true; setH2AwaitHook(previousAwait);
    if (previousCut === undefined) delete STORE_CUT.hook; else STORE_CUT.hook = previousCut;
    try { await gateway?.close(); if (f !== undefined) { await f.owner.flush(); snapshot('final'); } }
    finally { ledger.trace = h2Trace; ledger.cutCount = cutCount; ledger.reportCount = reports; json('observation.json', ledger); }
  });
  f = await relayStorageFixture(t, { label: 'standalone-099a' });
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: null, reason: 'standalone-099a' });
  const connectorSigner = { session: f.connectorSigner.session, signHash(value) { signs++; return f.connectorSigner.signHash(value); } };
  gateway = await f.open({ relay: { expiresAfterMs: 60_000 }, connectorSigner });
  ledger.operationId = f.operationId; snapshot('before');
  const marker = join(f.config.storage, 'irontrellis-storage-generation.json');
  const anchors = fs.readdirSync(dirname(f.local.historyFile)).filter(name => name.startsWith(basename(f.local.historyFile) + '.attempt-storage-'));
  assert.equal(anchors.length, 1); const anchor = join(dirname(f.local.historyFile), anchors[0]);
  const beforeMarker = fs.readFileSync(marker), beforeAnchor = fs.readFileSync(anchor);
  save('marker-before.json', beforeMarker); save('anchor-before.json', beforeAnchor);
  fault = inspectorReadFault(f.local.historyFile, () => signs, ledger.readFaults);
  setH2AwaitHook(name => {
    if (name === 'gateway/relay-await-001') ready = true;
    if (name === 'gateway/await-018') { reports++; const encoded = f.persist(); save('retry-report.json', encoded.canonicalText); }
    return previousAwait?.(name);
  });
  STORE_CUT.hook = point => {
    if (ready && point === 'line-appended') {
      cutCount++; delete STORE_CUT.hook; fault.arm();
      ledger.cut = { point, signs, qualification: 'Actual selected Core INTENT line appended; test-side EIO before remaining append stages.' };
      throw Object.assign(new Error('AT099(a) synthetic line-appended uncertainty'), { code: 'EIO' });
    }
    return previousCut?.(point);
  };
  const firstStart = h2Trace.length;
  ledger.first = await gateway.run('create_incident_ticket', relayTitle);
  ledger.firstTrace = h2Trace.slice(firstStart); assert.equal(fault.restore(), true);
  snapshot('unknown-landed'); const landed = relayRows(f), admission = f.state().intentAdmissions.get(f.operationId);
  assert.equal(cutCount, 1); assert.ok(ledger.readFaults.length > 0, 'the actual public inspectRelayLog read must fail');
  assert.equal(ledger.readFaults.every(value => value.signs === 1), true, 'read fault is SIGN-free after the sole intent signature');
  assert.equal(ledger.first.status, 'NOT_DISPATCHED', JSON.stringify(ledger.first)); assert.equal(ledger.first.reason, 'WRITE_UNCONFIRMED');
  assert.deepEqual(ledger.first.relayWrite, { kind: 'INTENT', written: 'UNKNOWN', eventId: landed[0]?.id });
  assert.equal(ledger.first.dispatchPerformed, false); assert.equal(ledger.first.externalOutcome, 'NOT_PROVEN');
  assert.equal(landed.length, 1); assert.equal(landed[0].type, 'RELAY_INTENT_RECORDED'); assert.ok(admission);
  assert.equal(landed[0].data.admissionEventId, admission.admissionEventId); assert.equal(signs, 1);
  assert.equal(f.countCalls(), 0); assert.equal(fs.existsSync(f.paths().attempt), false); assert.equal(fs.existsSync(f.paths().barrier), false);
  assert.equal(f.state().intentConsumptions.has(f.operationId), false);
  assert.equal(ledger.firstTrace.some(mark => mark.kind === 'VALIDATE' && mark.name === 'V1'), false);
  assert.equal(ledger.firstTrace.some(mark => mark.kind === 'DISPATCH_START'), false); assert.equal(reports, 0);
  const beforeRetry = f.historyBytes(), retryStart = h2Trace.length;
  ledger.second = await gateway.run('create_incident_ticket', relayTitle); ledger.retryTrace = h2Trace.slice(retryStart);
  snapshot('retried'); const after = relayRows(f);
  assert.equal(ledger.second.status, 'RESPONSE_RETAINED', JSON.stringify(ledger.second)); assert.equal(ledger.second.operationId, f.operationId);
  assert.equal(after.filter(event => event.type === 'RELAY_INTENT_RECORDED').length, 1); assert.equal(after[0].id, ledger.first.relayWrite.eventId);
  assert.deepEqual(after.map(event => event.type), ['RELAY_INTENT_RECORDED', 'RELAY_RESULT_RECORDED']);
  assert.equal(after.some(event => event.type === 'RELAY_COMPENSATION_RECORDED'), false, 'no intervening operator command/expiry');
  assert.equal(f.state().intentAdmissions.get(f.operationId).admissionEventId, admission.admissionEventId);
  assert.equal(signs, 2, 'retry signs ANCHORED only, not another INTENT'); assert.equal(cutCount, 1); assert.equal(reports, 1);
  assert.equal(f.countCalls(), 1); assert.equal(fs.existsSync(f.paths().attempt), true); assert.equal(fs.existsSync(f.paths().barrier), true);
  assert.deepEqual(f.historyBytes().subarray(0, beforeRetry.length), beforeRetry);
  assert.deepEqual(fs.readFileSync(marker), beforeMarker); assert.deepEqual(fs.readFileSync(anchor), beforeAnchor);
  save('marker-after.json', fs.readFileSync(marker)); save('anchor-after.json', fs.readFileSync(anchor));
  const provider = join(f.config.upstreams.find(server => server.id === 'tickets').args[1], 'tickets.calls.jsonl'); save('provider.calls.jsonl', fs.readFileSync(provider));
  ledger.candidate = { eventId: landed[0].id, presentAfterFirst: true, intentRowsAfterRetry: 1, sameAdmission: true };
  json('observation.json', ledger);
  t.diagnostic(JSON.stringify({ first: ledger.first, second: ledger.second, candidate: ledger.candidate, cutCount, failedInspectorReads: ledger.readFaults.length,
    qualification: 'Actual native(a) only; one SIGN-free test-side filesystem read fault, no corrupted history or intervening command.' }));
});
