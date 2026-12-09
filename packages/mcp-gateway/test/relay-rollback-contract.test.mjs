// r4 AT116 / SPEC6.10: commands use the history as accepted by the owner.
// Every command below is a real spawned CLI, with real native SIGN gates in e/f.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { loadOwnerKeyFile, openHistoryStore, ownerKeyPathFor, relayCommandRowId } from '@ramex-labs/irontrellis';
import { tracked } from './support/tmp.mjs';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';

const OPS = fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url));
const CORE = new URL('../../core/dist/index.js', import.meta.url).href;
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const bytes = f => readFileSync(f.local.historyFile);
const pin = f => readFileSync(f.local.historyFile + '.head');
const rows = f => f.state().events.filter(event => event.type === 'RELAY_COMPENSATION_RECORDED' && event.data.intentId === f.operationId);
const command = (f, kind, commandId) => [kind === 'HELD' ? 'relay-hold' : kind === 'RELEASED' ? 'relay-release' : 'relay-cancel',
  '--config', f.configFile, '--operation', f.operationId, '--command-id', commandId,
  '--operator-session', f.operator.session, '--operator-key', f.operator.keyFile, '--reason', 'ops:rollback-contract'];

// Passive traces of real public-store errors preserve the error and its timing.
// The SIGN wrapper parks immediately before calling Node's original crypto.sign.
function preload(t, f, { park = false } = {}) {
  const directory = tracked(mkdtempSync(join(tmpdir(), 'rollback-command-trace-')));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const path = join(directory, 'preload.mjs'), trace = join(directory, 'trace.json');
  const entered = join(directory, 'entered.json'), release = join(directory, 'release');
  writeFileSync(path, `
import fs from 'node:fs';
import crypto from 'node:crypto';
import { syncBuiltinESMExports } from 'node:module';
import { openHistoryStore } from ${JSON.stringify(CORE)};
const history = ${JSON.stringify(f.local.historyFile)};
const phases = [], errors = [];
const phase = (name, detail = {}) => { if (phases.length < 40) phases.push({ name, ...detail }); };
const inspect = openHistoryStore(history, { inspect: true, witness: false });
const prototype = Object.getPrototypeOf(inspect);
inspect.close();
for (const method of ['state', 'withExclusiveWriter', 'appendAt', 'appendAllAt']) {
  const original = prototype[method];
  if (typeof original !== 'function') continue;
  prototype[method] = function (...args) {
    try { return original.apply(this, args); }
    catch (error) {
      if (this.path === history && errors.length < 40) errors.push({ method, name: error.name, code: error.code });
      throw error;
    }
  };
}
let signCalls = 0, nativeSignReturns = 0;
const nativeSign = crypto.sign;
crypto.sign = (...args) => {
  signCalls++;
  phase('native-sign-enter', { signCalls });
  if (${JSON.stringify(park)} && signCalls === 1) {
    const marker = { pid: process.pid, signCalls, writerLockPresent: fs.existsSync(history + '.writer-lock'),
      stack: new Error('actual native SIGN boundary').stack?.split('\\n').slice(0, 10) };
    // The parent polls for this file and parses it at once: write it whole under a temporary name, then rename it
    // into place, so the parent can never read an empty or partly written marker (Unexpected end of JSON input).
    fs.writeFileSync(${JSON.stringify(entered + '.tmp')}, JSON.stringify(marker)); fs.renameSync(${JSON.stringify(entered + '.tmp')}, ${JSON.stringify(entered)});
    phase('native-sign-parked', { writerLockPresent: marker.writerLockPresent });
    const limit = performance.now() + 12000;
    while (!fs.existsSync(${JSON.stringify(release)})) {
      if (performance.now() >= limit) throw new Error('test native SIGN gate was not released');
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10);
    }
    phase('native-sign-released');
  }
  const value = nativeSign(...args);
  nativeSignReturns++;
  phase('native-sign-return', { nativeSignReturns });
  return value;
};
syncBuiltinESMExports();
process.on('exit', code => fs.writeFileSync(${JSON.stringify(trace)}, JSON.stringify({ code, signCalls, nativeSignReturns, phases, errors })));
`, { mode: 0o600 });
  return { path, trace, entered, release };
}
function parse(child) {
  assert.equal(child.error, undefined, String(child.error));
  assert.equal(child.signal, null, child.stderr);
  return { exit: child.status, output: JSON.parse(child.stdout) };
}
function invoke(t, f, args) {
  const control = preload(t, f);
  const child = spawnSync(process.execPath, ['--import', pathToFileURL(control.path).href, OPS, ...args], { encoding: 'utf8', timeout: 20_000 });
  return { ...parse(child), control, trace: JSON.parse(readFileSync(control.trace)), stdout: child.stdout, stderr: child.stderr };
}
function observe(t, label, f, before, invoked, extra = {}) {
  t.diagnostic('AT116_FACTS_JSON_BASE64 ' + Buffer.from(JSON.stringify({ label,
    historyBeforeSha256: digest(before), historyAfterSha256: digest(bytes(f)), historyBytesUnchanged: before.equals(bytes(f)),
    H: f.state().events.length, U: f.countCalls(), A: existsSync(f.paths().attempt),
    compensations: rows(f).map(event => ({ id: event.id, kind: event.data.kind, commandId: event.data.commandId })),
    ...(invoked === undefined ? {} : { exit: invoked.exit, output: invoked.output, trace: invoked.trace,
      childStdoutBase64: Buffer.from(invoked.stdout).toString('base64'), childStderrBase64: Buffer.from(invoked.stderr).toString('base64') }),
    ...extra })).toString('base64'));
}
function noRelayFiles(f) {
  assert.equal(existsSync(f.config.storage), true, 'N0 inspects live storage before cleanup');
  const visit = directory => {
    for (const entry of readdirSync(directory, { withFileTypes: true })) {
      assert.equal(entry.name.includes('relay'), false, `N0: ${join(directory, entry.name)}`);
      if (entry.isDirectory()) visit(join(directory, entry.name));
    }
  };
  visit(f.config.storage);
  assert.equal(f.countCalls(), 0); assert.equal(existsSync(f.paths().attempt), false);
  const ids = rows(f).map(event => event.id);
  assert.equal(new Set(ids).size, ids.length, 'accepted history holds at most one row per command id');
}
function recorded(f, actual, commandId) {
  assert.equal(actual.exit, 0, JSON.stringify(actual.output));
  assert.equal(actual.output.status, 'RECORDED'); assert.equal(actual.output.written, true);
  assert.equal(actual.output.commandId, commandId);
  assert.equal(actual.output.eventId, relayCommandRowId(f.operationId, commandId));
  assert.equal(rows(f).filter(event => event.data.commandId === commandId).length, 1);
}
async function setup(t, label) {
  const f = await relayStorageFixture(t, { label }), operator = await f.installOperator();
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'rollback-contract' });
  const gateway = await f.open({ relay: { expiresAfterMs: 60_000 } }), beforeAdmission = bytes(f);
  const waiting = await gateway.run('create_incident_ticket', relayTitle);
  assert.equal(waiting.status, 'NOT_DISPATCHED', JSON.stringify(waiting)); assert.equal(waiting.reason, 'DELAYED');
  assert.equal(f.state().relays.get(f.operationId).status, 'PENDING');
  await gateway.close();
  const ready = { ...f, operator }, beforeHold = bytes(f);
  recorded(ready, invoke(t, ready, command(ready, 'HELD', 'k1')), 'k1');
  const afterHold = bytes(f);
  recorded(ready, invoke(t, ready, command(ready, 'RELEASED', 'k2')), 'k2');
  assert.equal(f.state().relays.get(f.operationId).held, false);
  return { ...ready, beforeAdmission, beforeHold, afterHold,
    originalAdmission: f.state().intentAdmissions.get(f.operationId).admissionEventId };
}
function cut(f, prefix) {
  const beforePin = pin(f);
  assert.ok(bytes(f).subarray(0, prefix.length).equals(prefix), 'cut uses an actual previously captured byte prefix');
  writeFileSync(f.local.historyFile, prefix);
  assert.deepEqual(pin(f), beforePin, 'cut retains every byte of the existing pin');
  return beforePin;
}
function accept(f, prefix) {
  const owner = openHistoryStore(f.local.historyFile, { acceptRollback: true,
    signer: loadOwnerKeyFile(ownerKeyPathFor(f.local.historyFile)), witness: false });
  try {
    assert.equal(owner.state().head.position, f.state().head.position);
    const verification = owner.verify();
    assert.ok(verification.rollbackAcceptedAt !== undefined, 'supported owner acceptance records rollback provenance');
  } finally { owner.close(); }
  assert.deepEqual(bytes(f), prefix, 'acceptance re-pins without appending a history row');
}

// A fresh actual setup/history is used for every literal case and SIGN variant.
test('AT-116(a): an unaccepted cut halts old hold, old release and new cancel before any native signature', async t => {
  const f = await setup(t, 'rollback-a'), retainedPin = cut(f, f.afterHold);
  for (const [kind, id] of [['HELD', 'k1'], ['RELEASED', 'k2'], ['CANCELLED', 'new-cancel']]) {
    const actual = invoke(t, f, command(f, kind, id));
    observe(t, `a:${id}`, f, f.afterHold, actual);
    assert.equal(actual.exit, 2); assert.equal(actual.output.status, 'HALTED');
    assert.equal(actual.output.reason, 'ROLLBACK_DETECTED'); assert.equal(actual.output.written, false);
    assert.equal(actual.trace.signCalls, 0); assert.equal(actual.trace.nativeSignReturns, 0);
    assert.deepEqual(bytes(f), f.afterHold); assert.deepEqual(pin(f), retainedPin);
  }
  noRelayFiles(f);
});

test('AT-116(b): accepted cut finds the surviving hold and records the removed release once', async t => {
  const f = await setup(t, 'rollback-b'); cut(f, f.afterHold); accept(f, f.afterHold);
  const held = invoke(t, f, command(f, 'HELD', 'k1'));
  observe(t, 'b:k1', f, f.afterHold, held);
  assert.equal(held.exit, 0); assert.equal(held.output.status, 'ALREADY_RECORDED'); assert.equal(held.output.written, false);
  assert.equal(held.output.eventId, relayCommandRowId(f.operationId, 'k1')); assert.equal(held.trace.signCalls, 0);
  assert.deepEqual(bytes(f), f.afterHold);
  const released = invoke(t, f, command(f, 'RELEASED', 'k2'));
  observe(t, 'b:k2', f, f.afterHold, released); recorded(f, released, 'k2');
  assert.deepEqual(rows(f).map(event => event.data.kind), ['HELD', 'RELEASED']);
  noRelayFiles(f);
});

test('AT-116(c): accepted cut before hold refuses release, then records hold and release in the accepted history', async t => {
  const f = await setup(t, 'rollback-c'); cut(f, f.beforeHold); accept(f, f.beforeHold);
  const firstRelease = invoke(t, f, command(f, 'RELEASED', 'k2'));
  observe(t, 'c:k2-before-hold', f, f.beforeHold, firstRelease);
  assert.equal(firstRelease.exit, 2); assert.equal(firstRelease.output.status, 'REFUSED');
  assert.equal(firstRelease.output.reason, 'RELAY_HOLD_STATE'); assert.equal(firstRelease.output.written, false);
  assert.equal(firstRelease.trace.signCalls, 0); assert.deepEqual(bytes(f), f.beforeHold);
  recorded(f, invoke(t, f, command(f, 'HELD', 'k1')), 'k1');
  const released = invoke(t, f, command(f, 'RELEASED', 'k2'));
  observe(t, 'c:hold-then-release', f, f.beforeHold, released); recorded(f, released, 'k2');
  assert.deepEqual(rows(f).map(event => event.data.kind), ['HELD', 'RELEASED']);
  noRelayFiles(f);
});

test('AT-116(d): an accepted cut before admission lets the same command apply once to the newly admitted chain', async t => {
  const f = await setup(t, 'rollback-d'); cut(f, f.beforeAdmission); accept(f, f.beforeAdmission);
  assert.equal(f.state().intentAdmissions.has(f.operationId), false); assert.equal(f.state().relays.has(f.operationId), false);
  const gateway = await f.open({ relay: { expiresAfterMs: 60_000 } });
  const waiting = await gateway.run('create_incident_ticket', relayTitle);
  assert.equal(waiting.status, 'NOT_DISPATCHED'); assert.equal(waiting.reason, 'DELAYED');
  assert.notEqual(f.state().intentAdmissions.get(f.operationId).admissionEventId, f.originalAdmission);
  const before = bytes(f), held = invoke(t, f, command(f, 'HELD', 'k1'));
  observe(t, 'd:new-admission', f, before, held, { decision14: 'the command applies to the accepted history',
    oldAdmission: f.originalAdmission, newAdmission: f.state().intentAdmissions.get(f.operationId).admissionEventId });
  recorded(f, held, 'k1'); assert.equal(f.state().relays.get(f.operationId).held, true);
  assert.deepEqual(rows(f).map(event => event.data.kind), ['HELD']);
  noRelayFiles(f);
});

function start(t, args, control) {
  const child = spawn(process.execPath, ['--import', pathToFileURL(control.path).href, OPS, ...args], { stdio: ['ignore', 'pipe', 'pipe'], timeout: 20_000 });
  let stdout = '', stderr = '';
  child.stdout.setEncoding('utf8'); child.stderr.setEncoding('utf8');
  child.stdout.on('data', value => { stdout += value; }); child.stderr.on('data', value => { stderr += value; });
  const completed = new Promise((resolve, reject) => { child.once('error', reject); child.once('close', (status, signal) => resolve({ status, signal, stdout, stderr })); });
  t.after(() => { if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL'); });
  return { child, completed, snapshot: () => ({ pid: child.pid, exitCode: child.exitCode, signalCode: child.signalCode, stdout, stderr }) };
}
async function waitForSign(control, running) {
  const limit = performance.now() + 10_000;
  while (!existsSync(control.entered)) {
    assert.ok(performance.now() < limit && running.child.exitCode === null,
      'actual native SIGN gate not reached: ' + JSON.stringify(running.snapshot()));
    await new Promise(resolve => setTimeout(resolve, 10));
  }
  return JSON.parse(readFileSync(control.entered));
}
for (const accepted of [false, true]) {
  for (const cutPoint of ['before-release', 'before-hold']) {
    test(`AT-116(${accepted ? 'f' : 'e'}): a native SIGN parked across a ${accepted ? 'owner-accepted' : 'unaccepted'} cut ${cutPoint} cannot append`, { timeout: 30_000 }, async t => {
      const f = await setup(t, `rollback-${accepted ? 'f' : 'e'}-${cutPoint}`), control = preload(t, f, { park: true });
      const args = command(f, 'HELD', 'k3'), running = start(t, args, control);
      try {
        const marker = await waitForSign(control, running);
        assert.equal(marker.signCalls, 1); assert.equal(marker.writerLockPresent, false, 'native SIGN is parked outside the writer lock');
        const prefix = cutPoint === 'before-release' ? f.afterHold : f.beforeHold, retainedPin = cut(f, prefix);
        if (accepted) accept(f, prefix);
        writeFileSync(control.release, 'release native SIGN');
        const child = await running.completed, actual = { ...parse(child), trace: JSON.parse(readFileSync(control.trace)), stdout: child.stdout, stderr: child.stderr };
        observe(t, `${accepted ? 'f' : 'e'}:${cutPoint}`, f, prefix, actual, { nativeSignMarker: marker, ownerAccepted: accepted });
        noRelayFiles(f); // Inspect live storage even when a following contract assertion fails.
        assert.equal(bytes(f).equals(prefix), true, 'a parked operator handle never appends to a cut history, even after owner acceptance: ' +
          JSON.stringify({ expectedSha256: digest(prefix), actualSha256: digest(bytes(f)) }));
        assert.equal(rows(f).filter(event => event.data.commandId === 'k3').length, 0);
        assert.equal(actual.exit, 2, JSON.stringify(actual.output));
        assert.ok(['HALTED', 'REFUSED'].includes(actual.output.status), JSON.stringify(actual.output));
        assert.equal(actual.output.written, false);
        // Root's signed-prefix repair specifies this exact Core refusal.
        // Public-store errors remain passive observations: the prefix fence
        // may refuse before any traced public-store method throws.
        assert.equal(actual.output.reason, 'ROLLBACK_DETECTED');
        assert.equal(actual.trace.signCalls, 1); assert.equal(actual.trace.nativeSignReturns, 1);
        if (!accepted) assert.deepEqual(pin(f), retainedPin);
        else {
          const fresh = invoke(t, f, args);
          observe(t, `f:${cutPoint}:fresh-repeat`, f, prefix, fresh);
          if (cutPoint === 'before-release') {
            assert.equal(fresh.exit, 2); assert.equal(fresh.output.status, 'REFUSED'); assert.equal(fresh.output.reason, 'RELAY_HOLD_STATE');
            assert.equal(fresh.output.written, false); assert.equal(fresh.trace.signCalls, 0); assert.deepEqual(bytes(f), prefix);
            recorded(f, invoke(t, f, command(f, 'RELEASED', 'k2')), 'k2');
            recorded(f, invoke(t, f, args), 'k3');
          } else recorded(f, fresh, 'k3');
        }
        noRelayFiles(f);
      } finally {
        writeFileSync(control.release, 'release native SIGN'); await running.completed;
      }
    });
  }
}
