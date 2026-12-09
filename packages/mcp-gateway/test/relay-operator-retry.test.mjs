// Real relay r4 operator commands, through their spawned CLI boundary. R4-N1:
// RECORDED/written:true establishes that this logical command is recorded after
// this invocation's append attempt; it does not attribute the physical append.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { tracked } from './support/tmp.mjs';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';
import { IronTrellisError, relayCommandRowId } from '@ramex-labs/irontrellis';
import { classifyRelayWrite } from '@ramex-labs/irontrellis/adapter';
// f21 round 3: Windows has no signals; a process killed there ends with no signal and a non-zero status.
const killedBySignal = (result, message) => process.platform === "win32" ? assert.ok(result.signal === "SIGKILL" || (result.signal === null && result.status !== 0), message ?? "killed") : assert.equal(result.signal, "SIGKILL", message);

const OPS = fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url));
const CORE_SEAMS = new URL('../../core/test/support/seams-live.mjs', import.meta.url).href;
const CORE_INDEX = new URL('../../core/dist/index.js', import.meta.url).href;
const GATEWAY_MODULE = new URL('../dist/gateway.js', import.meta.url).href;
const CONFIG_MODULE = new URL('../dist/config.js', import.meta.url).href;
const ops = (args, { preload, ...options } = {}) => spawnSync(process.execPath,
  [...(preload === undefined ? [] : ['--import', pathToFileURL(preload).href]), OPS, ...args], {
    encoding: 'utf8', timeout: 20_000, ...options,
  });

function answer(child, exit = 0) {
  assert.equal(child.error, undefined, String(child.error));
  assert.equal(child.signal, null, child.stderr);
  assert.equal(child.status, exit, child.stderr + child.stdout);
  const value = JSON.parse(child.stdout.trim());
  assert.equal(typeof value, 'object');
  return value;
}

// All faults run in the actual command's process. The product does not read a
// test environment switch. A peer is started only after the writer lock is gone,
// immediately before the failed command's own history reread.
function faultPreload(t, historyFile, { point, kill = false, unavailable = false, peerArgs, now, parkSign, moveOnSign,
  armAtAwait, awaitOccurrence = 1, startPaused = false, postAppend = false, closeFlush = false } = {}) {
  const directory = tracked(mkdtempSync(join(tmpdir(), 'relay-cli-fault-')));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const path = join(directory, 'preload.mjs'), reached = join(directory, 'reached.json'), peerResult = join(directory, 'peer.json');
  const signs = join(directory, 'signs.json');
  const phases = join(directory, 'phases.jsonl');
  const code = `
import fs from 'node:fs';
import crypto from 'node:crypto';
import { syncBuiltinESMExports } from 'node:module';
import { spawnSync } from 'node:child_process';
import { POST_APPEND, STORE_CUT, setH2AwaitHook } from ${JSON.stringify(CORE_SEAMS)};
const history = ${JSON.stringify(historyFile)}, point = ${JSON.stringify(point)};
${now === undefined ? '' : `Date.now = () => ${JSON.stringify(now)};`}
const peerArgs = ${JSON.stringify(peerArgs ?? null)}, unavailable = ${JSON.stringify(unavailable)};
const reached = ${JSON.stringify(reached)}, peerResult = ${JSON.stringify(peerResult)};
const original = { openSync: fs.openSync, readSync: fs.readSync, readFileSync: fs.readFileSync,
  closeSync: fs.closeSync, existsSync: fs.existsSync, writeFileSync: fs.writeFileSync, unlinkSync: fs.unlinkSync };
let phaseCount = 0;
function phase(name, data = {}) {
  if (phaseCount >= 40) return;
  original.writeFileSync(${JSON.stringify(phases)}, JSON.stringify({ index: ++phaseCount, phase: name, pid: process.pid, ...data }) + '\\n', { flag: 'a' });
}
phase('preload-start');
const descriptors = new Map();
let signs = 0, appendObserved = false, historyReadsAfterAppend = 0;
const originalSign = crypto.sign;
crypto.sign = (...args) => {
  signs++;
  phase('sign-enter', { signs });
  ${moveOnSign === undefined ? '' : `
  const source = [
    'const core = await import(' + JSON.stringify(${JSON.stringify(CORE_INDEX)}) + ');',
    'const owner = core.openLocalOwner({ ...' + JSON.stringify(${JSON.stringify(moveOnSign)}) + ', now: Date.now });',
    'try { await owner.createAgent({id:' + JSON.stringify('moved:' + signs) + '}); await owner.flush(); } finally { owner.close(); }',
  ].join('\\n');
  phase('peer-owner-start', { signs });
  const peer = spawnSync(process.execPath, ['--input-type=module', '-e', source], { encoding: 'utf8', timeout: 10000 });
  phase('peer-owner-finish', { status: peer.status, signal: peer.signal, error: peer.error?.message, stderrTail: peer.stderr?.slice(-1000) });
  if (peer.status !== 0) throw new Error('peer head move failed: ' + peer.stderr);
  `}
  ${parkSign === undefined ? '' : `
  const marker = { pid: process.pid, writerLockPresent: original.existsSync(history + '.writer-lock'),
    stack: new Error('test SIGN entry').stack?.split('\\n').slice(0, 9) };
  // Written whole, then renamed into place: the test polls for this file, and a file that exists may not hold its JSON yet.
  original.writeFileSync(${JSON.stringify(parkSign.entered + '.tmp')}, JSON.stringify(marker));
  fs.renameSync(${JSON.stringify(parkSign.entered + '.tmp')}, ${JSON.stringify(parkSign.entered)});
  phase('sign-park-enter', { signs, ...marker });
  const limit = performance.now() + 10000;
  while (!original.existsSync(${JSON.stringify(parkSign.release)})) {
    if (performance.now() >= limit) { phase('sign-park-timeout'); throw new Error('test SIGN gate was not released'); }
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10);
  }
  phase('sign-park-released', { signs });
  `}
  const result = originalSign(...args);
  phase('sign-return', { signs });
  return result;
};
process.on('exit', code => { phase('process-exit', { code, signs }); original.writeFileSync(${JSON.stringify(signs)}, JSON.stringify({ signs, appendObserved, historyReadsAfterAppend })); });
process.on('uncaughtExceptionMonitor', error => phase('uncaught-exception', { code: error.code, name: error.name, message: error.message?.slice(0, 1000) }));
let armed = false;
let enabled = ${JSON.stringify(!startPaused)}, ready = ${JSON.stringify(armAtAwait === undefined && !startPaused)}, awaitVisits = 0;
${armAtAwait === undefined ? '' : `setH2AwaitHook(name => { if (enabled && name === ${JSON.stringify(armAtAwait)} && ++awaitVisits === ${JSON.stringify(awaitOccurrence)}) ready = true; });`}
const isHistory = path => typeof path === 'string' && (path === history || path.startsWith(history + '.state') || path === history + '.head');
const observedReads = new Set();
function runPeer(trigger) {
  if (!armed || peerArgs === null || original.existsSync(history + '.writer-lock')) return;
  armed = false;
  phase('peer-command-start', { trigger });
  const child = spawnSync(process.execPath, [${JSON.stringify(OPS)}, ...peerArgs], { encoding: 'utf8', timeout: 10000 });
  original.writeFileSync(peerResult, JSON.stringify({ status: child.status, signal: child.signal, stdout: child.stdout, stderr: child.stderr, error: child.error?.message }));
  phase('peer-command-finish', { trigger, status: child.status, signal: child.signal, error: child.error?.message });
}
function beforeRead(path, method) {
  if (appendObserved && path === history && (method === 'readSync' || method === 'readFileSync')) {
    historyReadsAfterAppend++; phase('history-read-after-append', { method });
  }
  if (isHistory(path) && !observedReads.has(path)) { observedReads.add(path); phase('history-read', { suffix: path.slice(history.length) }); }
  if (!armed || !isHistory(path)) return;
  runPeer('history-read');
  if (unavailable) throw Object.assign(new Error('synthetic command-id reread unavailable'), { code: 'EIO' });
}
fs.openSync = (path, ...args) => {
  beforeRead(path, 'openSync');
  try {
    const fd = original.openSync(path, ...args); descriptors.set(fd, path);
    if (path === history + '.writer-lock') phase('writer-lock-open', { flags: args[0] });
    return fd;
  } catch (error) { if (path === history + '.writer-lock') phase('writer-lock-open-error', { flags: args[0], code: error.code }); throw error; }
};
fs.readSync = (fd, ...args) => { beforeRead(descriptors.get(fd), 'readSync'); return original.readSync(fd, ...args); };
fs.readFileSync = (path, ...args) => { beforeRead(typeof path === 'number' ? descriptors.get(path) : path, 'readFileSync'); return original.readFileSync(path, ...args); };
fs.closeSync = fd => { descriptors.delete(fd); return original.closeSync(fd); };
fs.unlinkSync = (path, ...args) => {
  const result = original.unlinkSync(path, ...args);
  if (path === history + '.writer-lock') { phase('writer-lock-release'); runPeer('writer-lock-released'); }
  return result;
};
syncBuiltinESMExports();
phase('preload-ready');
STORE_CUT.hook = name => {
  if (enabled && name === 'line-appended') { appendObserved = true; phase('line-appended'); }
  if (!ready || name !== point) return;
  delete STORE_CUT.hook;
  original.writeFileSync(reached, JSON.stringify({ point: name }));
  if (${JSON.stringify(kill)}) process.kill(process.pid, 'SIGKILL');
  armed = unavailable || peerArgs !== null;
  throw Object.assign(new Error('synthetic operator append uncertainty'), { code: 'EIO' });
};
${postAppend ? `POST_APPEND.attestation = committed => {
  delete POST_APPEND.attestation;
  phase('post-append-fault', { eventId: committed.eventId });
  original.writeFileSync(reached, JSON.stringify({ point: 'POST', eventId: committed.eventId }));
  throw new TypeError('synthetic severe post-append finding');
};` : ''}
${closeFlush ? `
const { openHistoryStore } = await import(${JSON.stringify(CORE_INDEX)});
const probe = openHistoryStore(history, { inspect: true, witness: false });
const storePrototype = Object.getPrototypeOf(probe), originalFlush = storePrototype.flush;
probe.close();
storePrototype.flush = function (...args) {
  if (this.path === history && appendObserved) {
    storePrototype.flush = originalFlush;
    phase('close-flush-fault');
    original.writeFileSync(reached, JSON.stringify({ point: 'close-flush', code: 'AT101_CLOSE_FLUSH' }));
    return Promise.reject(Object.assign(new Error('synthetic close flush failure'), { code: 'AT101_CLOSE_FLUSH' }));
  }
  return originalFlush.apply(this, args);
};
` : ''}
export function beginFaultWindow() { enabled = true; ready = ${JSON.stringify(armAtAwait === undefined)}; awaitVisits = 0; phase('fault-window-open'); }
export function retireFault() { armed = false; enabled = false; ready = false; delete STORE_CUT.hook; setH2AwaitHook(undefined); }
`;
  writeFileSync(path, code, { mode: 0o600 });
  return { path, reached, peerResult, signs, phases };
}

const row = (f, commandId) => f.state().events.find(event => event.id === relayCommandRowId(f.operationId, commandId));
const historyRows = f => f.state().events.filter(event => event.type === 'RELAY_COMPENSATION_RECORDED' && event.data.intentId === f.operationId);
const assertNoRelayFiles = f => assert.deepEqual(
  f.config.storage === undefined || !existsSync(f.config.storage) ? [] : readdirSync(f.config.storage).filter(name => name.includes('relay')), []);

async function fixture(t, label, { seed = true } = {}) {
  const f = await relayStorageFixture(t, { label }), operator = await f.installOperator();
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'operator-retry' });
  if (seed) {
    const gateway = await f.open({ relay: { expiresAfterMs: 60_000 } });
    const first = await gateway.run('create_incident_ticket', relayTitle);
    assert.equal(f.state().relays.get(f.operationId)?.status, 'PENDING', JSON.stringify(first));
    assert.equal(f.countCalls(), 0);
    assert.equal(existsSync(f.paths().attempt), false);
    assert.equal(existsSync(f.requestPath()), true, 'the actual gateway retained the request before admitting the call');
    await gateway.close();
  }
  const ready = { ...f, operator };
  t.after(() => assertNoRelayFiles(ready));
  return ready;
}

function command(f, kind, commandId, { expiresAt, reason = 'operator', signer = f.operator } = {}) {
  const name = { CANCELLED: 'relay-cancel', RESCHEDULED: 'relay-reschedule', HELD: 'relay-hold', RELEASED: 'relay-release' }[kind];
  assert.equal(typeof name, 'string');
  return [name, '--config', f.configFile, '--operation', f.operationId, '--command-id', commandId,
    '--operator-session', signer.session, '--operator-key', signer.keyFile,
    ...(kind === 'RESCHEDULED' ? ['--expires-at', new Date(expiresAt).toISOString()] : ['--reason', reason])];
}

function probe(t, f, args, fault = {}) {
  const control = faultPreload(t, f.local.historyFile, fault);
  return { child: ops(args, { preload: control.path }), control };
}

function assertAlready(f, result, commandId, rowsSince) {
  const original = row(f, commandId), state = f.state(), chain = state.relays.get(f.operationId);
  assert.ok(original);
  assert.equal(result.status, 'ALREADY_RECORDED');
  assert.equal(result.written, false);
  assert.equal(result.commandId, commandId);
  assert.equal(result.eventId, original.id);
  assert.deepEqual(result.recorded, {
    position: state.events.findIndex(event => event.id === original.id), seq: original.data.seq, at: original.timestamp,
  });
  assert.equal(result.rowsSince, rowsSince);
  assert.equal(result.rowsSince, chain.seq - original.data.seq);
  assert.equal(result.relay.held, chain.held);
  assert.equal(result.relay.expiresAt, chain.expiresAt);
}

function startOps(t, args, preload) {
  const child = spawn(process.execPath, ['--import', pathToFileURL(preload).href, OPS, ...args], { stdio: ['ignore', 'pipe', 'pipe'], timeout: 20_000 });
  let stdout = '', stderr = '';
  child.stdout.setEncoding('utf8'); child.stderr.setEncoding('utf8');
  child.stdout.on('data', value => { stdout += value; });
  child.stderr.on('data', value => { stderr += value; });
  t.after(() => { if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL'); });
  const completed = new Promise((resolve, reject) => {
    child.once('error', reject);
    child.once('close', (status, signal) => resolve({ status, signal, stdout, stderr }));
  });
  return { child, completed, snapshot: () => ({ pid: child.pid, exitCode: child.exitCode, signalCode: child.signalCode,
    stdoutTail: stdout.slice(-3000), stderrTail: stderr.slice(-3000) }) };
}

function gateDiagnostic(t, label, children) {
  const data = { label, children: children.map(({ started, control, entered }) => ({
    ...started.snapshot(), entered: existsSync(entered),
    enteredMarker: readMarker(entered) ?? null,
    phases: existsSync(control.phases) ? readFileSync(control.phases, 'utf8').trim().split('\n').slice(-16).map(line => JSON.parse(line)) : [],
    signs: existsSync(control.signs) ? JSON.parse(readFileSync(control.signs, 'utf8')) : null,
  })) };
  // TAP escapes backslashes in diagnostics. Base64 keeps captured JSON data
  // unambiguous without guessing how many escape layers a reporter applied.
  t.diagnostic('AT115_SIGN_GATE_JSON_BASE64 ' + Buffer.from(JSON.stringify(data)).toString('base64'));
}

/** A SIGN-gate marker: its parsed JSON, or undefined while it is absent or not yet written whole. writeFileSync creates the
 * file before it writes the bytes, so existence alone does not mean the marker can be read (AT-115(d) failed this way). */
function readMarker(path) {
  if (!existsSync(path)) return undefined;
  try { return JSON.parse(readFileSync(path, 'utf8')); } catch (error) { if (error instanceof SyntaxError) return undefined; throw error; }
}

/** Waits until every marker exists and holds complete JSON; returns the parsed markers. */
async function waitForMarkers(paths) {
  const until = performance.now() + 10_000;
  for (;;) {
    const markers = paths.map(readMarker);
    if (markers.every(marker => marker !== undefined)) return markers;
    assert.ok(performance.now() < until, `SIGN gate not reached: ${paths.filter((path, i) => markers[i] === undefined).join(', ')}`);
    await new Promise(resolve => setTimeout(resolve, 10));
  }
}

async function waitForFiles(paths) {
  const until = performance.now() + 10_000;
  while (!paths.every(path => existsSync(path))) {
    assert.ok(performance.now() < until, `SIGN gate not reached: ${paths.filter(path => !existsSync(path)).join(', ')}`);
    await new Promise(resolve => setTimeout(resolve, 10));
  }
}

function runGatewayChild(t, f, { fault = {}, runNow, betweenArgs } = {}) {
  const control = faultPreload(t, f.local.historyFile, { ...fault, startPaused: true });
  const driver = control.path.replace(/preload[.]mjs$/, 'gateway-driver.mjs');
  const immutables = { destination: f.trustRoot.destination, namespaceId: f.trustRoot.namespaceId,
    publisher: f.manifest.publisher, chainId: f.manifest.chain.id, mode: 'CONSENSUS_VERIFIED' };
  const code = `
import { createGateway } from ${JSON.stringify(GATEWAY_MODULE)};
import { loadGatewayConfig } from ${JSON.stringify(CONFIG_MODULE)};
import { openHistoryStore } from ${JSON.stringify(CORE_INDEX)};
import { spawnSync } from 'node:child_process';
import { beginFaultWindow, retireFault } from ${JSON.stringify(pathToFileURL(control.path).href)};
const loaded = loadGatewayConfig(${JSON.stringify(f.configFile)});
let tick = Date.now();
const anchoring = { ...${JSON.stringify(f.anchoring)}, async readInstanceImmutables() { return ${JSON.stringify(immutables)}; } };
const gateway = await createGateway({ ...loaded.options, local: { ...loaded.options.local, now: () => tick }, anchoring, relay: { expiresAfterMs: 60000 } });
${runNow === undefined ? '' : `tick = ${JSON.stringify(runNow)};`}
beginFaultWindow();
let result;
try {
  const first = await gateway.run('create_incident_ticket', ${JSON.stringify(relayTitle)});
  retireFault();
  ${betweenArgs === undefined ? 'result = first;' : `
  const peer = spawnSync(process.execPath, [${JSON.stringify(OPS)}, ...${JSON.stringify(betweenArgs)}], { encoding: 'utf8', timeout: 10000 });
  if (peer.status !== 0) throw new Error('intervening operator failed: ' + peer.stderr + peer.stdout);
  const afterPeer = openHistoryStore(loaded.config.historyFile, { inspect: true, witness: false });
  try { tick = Math.max(tick, Date.now(), afterPeer.state().head.canonicalTime); }
  finally { afterPeer.close(); }
  const second = await gateway.run('create_incident_ticket', ${JSON.stringify(relayTitle)});
  result = { first, second, operator: JSON.parse(peer.stdout) };
  `}
} finally { retireFault(); await gateway.close(); }
process.stdout.write(JSON.stringify(result) + '\\n');
`;
  writeFileSync(driver, code, { mode: 0o600 });
  return { child: spawnSync(process.execPath, ['--import', pathToFileURL(control.path).href, driver], { encoding: 'utf8', timeout: 20_000 }), control };
}

test('AT-062: every operator write requires an operator-chosen command id before opening history', async t => {
  const f = await relayStorageFixture(t, { label: 'command-id-usage' });
  const history = join(f.directory, 'not-opened-history.jsonl'), config = join(f.directory, 'usage-gateway.json');
  writeFileSync(config, JSON.stringify({ ...f.config, historyFile: history }), { mode: 0o600 });
  for (const command of ['relay-cancel', 'relay-reschedule', 'relay-hold', 'relay-release']) {
    const extra = command === 'relay-reschedule'
      ? ['--expires-at', '2030-01-01T00:00:00Z'] : ['--reason', 'operator'];
    const child = ops([command, '--config', config, '--operation', 'operation:1',
      '--operator-session', 'operator:1', '--operator-key', f.config.keyFile, ...extra]);
    assert.equal(child.error, undefined, String(child.error));
    assert.equal(child.status, 2, child.stderr);
    assert.match(child.stderr + child.stdout, /--command-id/,
      'the missing flag is reported before opening the nonexistent history');
    assert.equal(existsSync(history), false);
    assert.deepEqual(child.signal, null);
  }
});

for (const kind of ['CANCELLED', 'RESCHEDULED', 'HELD', 'RELEASED']) {
  for (const landed of [true, false]) {
    test(`AT-062: ${kind} after UNKNOWN, first command ${landed ? 'landed' : 'absent'}`, async t => {
      const f = await fixture(t, `immediate-${kind}-${landed}`);
      if (kind === 'RELEASED') answer(ops(command(f, 'HELD', 'prepare')));
      const args = command(f, kind, 'original', { expiresAt: Date.now() + 120_000 });
      const first = probe(t, f, args, { point: landed ? 'line-appended' : 'before-append', unavailable: landed });
      const uncertain = answer(first.child, 4);
      assert.equal(existsSync(first.control.reached), true, 'fault was inside this command process');
      assert.equal(uncertain.status, 'WRITE_UNCONFIRMED');
      assert.equal(uncertain.written, 'UNKNOWN');
      assert.equal(uncertain.eventId, relayCommandRowId(f.operationId, 'original'));
      assert.equal(row(f, 'original') !== undefined, landed);
      const before = f.historyBytes(), repeated = probe(t, f, args), result = answer(repeated.child);
      if (landed) {
        assertAlready(f, result, 'original', 0);
        assert.deepEqual(f.historyBytes(), before);
        assert.equal(JSON.parse(readFileSync(repeated.control.signs)).signs, 0);
      } else {
        assert.equal(result.status, 'RECORDED');
        assert.equal(result.written, true);
        assert.equal(result.eventId, uncertain.eventId);
      }
      assert.equal(historyRows(f).filter(event => event.data.commandId === 'original').length, 1);
      assert.equal(f.countCalls(), 0);
      assertNoRelayFiles(f);
    });
  }
}

for (const scenario of [
  { kind: 'HELD', later: [['RELEASED']], held: false },
  { kind: 'HELD', later: [['RELEASED'], ['HELD'], ['RELEASED']], held: false },
  { kind: 'RELEASED', later: [['HELD']], held: true },
  { kind: 'RESCHEDULED', later: [['RESCHEDULED', 180_000]], deadline: 180_000 },
  { kind: 'RESCHEDULED', later: [['RESCHEDULED', 180_000], ['RESCHEDULED', 120_000]], deadline: 120_000 },
]) {
  test(`AT-062 R3-DR-01: recorded ${scenario.kind} retry preserves ${scenario.later.map(([kind]) => kind).join(',')}`, async t => {
    const f = await fixture(t, `interleaved-${scenario.kind}-${scenario.later.length}`), base = Date.now();
    if (scenario.kind === 'RELEASED') answer(ops(command(f, 'HELD', 'prepare')));
    const original = command(f, scenario.kind, 'original', { expiresAt: base + 120_000 });
    const first = probe(t, f, original, { point: 'line-appended', unavailable: true });
    assert.equal(answer(first.child, 4).status, 'WRITE_UNCONFIRMED');
    assert.equal(existsSync(first.control.reached), true);
    for (const [index, [kind, duration]] of scenario.later.entries()) {
      assert.equal(answer(ops(command(f, kind, `later:${index}`, { expiresAt: base + duration }))).status, 'RECORDED');
    }
    const before = f.historyBytes(), repeated = probe(t, f, original), result = answer(repeated.child);
    assertAlready(f, result, 'original', scenario.later.length);
    assert.deepEqual(f.historyBytes(), before);
    assert.equal(JSON.parse(readFileSync(repeated.control.signs)).signs, 0);
    if (scenario.held !== undefined) assert.equal(result.relay.held, scenario.held);
    if (scenario.deadline !== undefined) assert.equal(result.relay.expiresAt, base + scenario.deadline);
    assert.equal(historyRows(f).filter(event => event.data.commandId === 'original').length, 1);
    assert.equal(f.countCalls(), 0);
    assertNoRelayFiles(f);
  });
}

test('AT-062: an absent command applies once when repeated after other operators acted; a new decision needs a new id', async t => {
  const f = await fixture(t, 'absent-interleaved'), args = command(f, 'HELD', 'original');
  const first = probe(t, f, args, { point: 'before-append' });
  assert.equal(answer(first.child, 4).status, 'WRITE_UNCONFIRMED');
  assert.equal(row(f, 'original'), undefined);
  answer(ops(command(f, 'HELD', 'other-hold')));
  answer(ops(command(f, 'RELEASED', 'other-release')));
  assert.equal(answer(ops(args)).status, 'RECORDED');
  assert.deepEqual(historyRows(f).map(event => event.data.commandId), ['other-hold', 'other-release', 'original']);
  answer(ops(command(f, 'RELEASED', 'release-original')));
  const before = f.historyBytes(), conflict = probe(t, f, command(f, 'RELEASED', 'original'));
  assert.equal(answer(conflict.child, 2).reason, 'RELAY_COMMAND_ID_REUSED');
  assert.equal(JSON.parse(readFileSync(conflict.control.signs)).signs, 0);
  assert.deepEqual(f.historyBytes(), before);
  assert.equal(answer(ops(command(f, 'HELD', 'new-decision'))).status, 'RECORDED');
  assert.equal(f.state().relays.get(f.operationId).held, true);
  assert.equal(f.countCalls(), 0);
  assertNoRelayFiles(f);
});

test('AT-062: malformed command ids refuse before signing on a real pending chain', async t => {
  const f = await fixture(t, 'invalid-identifiers'), before = f.historyBytes();
  for (const id of ['with space', 'a'.repeat(129)]) {
    const result = probe(t, f, command(f, 'HELD', id)), value = answer(result.child, 2);
    assert.equal(value.status, 'REFUSED');
    assert.equal(value.reason, 'RELAY_COMMAND_ID_INVALID');
    assert.equal(value.written, false);
    assert.equal(JSON.parse(readFileSync(result.control.signs)).signs, 0);
    assert.deepEqual(f.historyBytes(), before);
  }
  assertNoRelayFiles(f);
});

for (const variant of ['older-deadline', 'intervening-cancel', 'older-hold']) {
  test(`AT-061: an absent candidate cannot claim an ${variant} row`, async t => {
    const f = await fixture(t, `own-id-${variant}`), deadline = Date.now() + 120_000;
    if (variant === 'older-deadline') answer(ops(command(f, 'RESCHEDULED', 'older', { expiresAt: deadline })));
    if (variant === 'older-hold') {
      answer(ops(command(f, 'HELD', 'older')));
      answer(ops(command(f, 'RELEASED', 'release-older')));
    }
    const kind = variant === 'older-deadline' ? 'RESCHEDULED' : 'HELD';
    const args = command(f, kind, 'absent', { expiresAt: deadline + 60_000 });
    const first = probe(t, f, args, { point: 'before-append',
      ...(variant === 'intervening-cancel' ? { peerArgs: command(f, 'CANCELLED', 'peer-cancel') } : {}) });
    const result = answer(first.child, 4);
    assert.equal(result.status, 'WRITE_UNCONFIRMED');
    assert.equal(result.written, 'UNKNOWN');
    assert.equal(result.eventId, relayCommandRowId(f.operationId, 'absent'));
    assert.equal(row(f, 'absent'), undefined);
    if (variant === 'intervening-cancel') {
      const peer = JSON.parse(readFileSync(first.control.peerResult));
      assert.equal(peer.status, 0, peer.stderr);
      assert.equal(f.state().relays.get(f.operationId).status, 'CANCELLED');
    }
    assert.equal(f.countCalls(), 0);
    assertNoRelayFiles(f);
  });
}

for (const peerKind of ['HELD', 'CANCELLED']) {
  test(`AT-061 ${peerKind === 'HELD' ? '(d), R4-N1' : '(e)'}: UNKNOWN reread sees a peer ${peerKind} at the same row id`, async t => {
    const f = await fixture(t, `peer-reread-${peerKind}`), args = command(f, 'HELD', 'shared');
    const first = probe(t, f, args, { point: 'before-append', peerArgs: command(f, peerKind, 'shared') });
    const result = answer(first.child, peerKind === 'HELD' ? 0 : 2);
    assert.equal(existsSync(first.control.reached), true);
    assert.equal(existsSync(first.control.peerResult), true, 'the peer actually ran before the exact-id reread');
    const peer = JSON.parse(readFileSync(first.control.peerResult));
    assert.equal(peer.status, 0, peer.stderr);
    assert.equal(JSON.parse(peer.stdout).status, 'RECORDED');
    if (peerKind === 'HELD') {
      assert.equal(result.status, 'RECORDED');
      assert.equal(result.written, true, 'R4-N1: this logical command is established, not physical-writer attribution');
      assert.equal(result.eventId, relayCommandRowId(f.operationId, 'shared'));
    } else {
      assert.equal(result.status, 'REFUSED');
      assert.equal(result.reason, 'RELAY_COMMAND_ID_REUSED');
      assert.equal(result.written, false, 'the fixed id proves this HELD command is absent');
    }
    assert.equal(historyRows(f).filter(event => event.data.commandId === 'shared').length, 1);
    assert.equal(row(f, 'shared').data.kind, peerKind);
    assert.equal(f.countCalls(), 0);
    assertNoRelayFiles(f);
  });
}

for (const afterAppend of [true, false]) {
  for (const interveningRelease of afterAppend ? [false, true] : [false]) {
    test(`AT-115: killed ${afterAppend ? 'after' : 'before'} append, no output${interveningRelease ? ', then another operator released' : ''}`, async t => {
      const f = await fixture(t, `kill-${afterAppend}-${interveningRelease}`), kind = afterAppend ? 'HELD' : 'CANCELLED';
      const args = command(f, kind, 'killed'), first = probe(t, f, args, {
        point: afterAppend ? 'line-appended' : 'before-append', kill: true,
      });
      killedBySignal(first.child, first.child.stderr);
      assert.equal(first.child.stdout, '', 'the operator had its id before the killed command printed anything');
      assert.equal(existsSync(first.control.reached), true);
      if (interveningRelease) answer(ops(command(f, 'RELEASED', 'later-release')));
      const before = f.historyBytes(), second = probe(t, f, args), result = answer(second.child);
      if (afterAppend) {
        assertAlready(f, result, 'killed', interveningRelease ? 1 : 0);
        assert.deepEqual(f.historyBytes(), before);
        assert.equal(JSON.parse(readFileSync(second.control.signs)).signs, 0);
      } else {
        assert.equal(result.status, 'RECORDED');
        assert.equal(result.written, true);
      }
      assert.equal(historyRows(f).filter(event => event.data.commandId === 'killed').length, 1);
      assert.equal(f.countCalls(), 0);
      assertNoRelayFiles(f);
    });
  }
}

test('AT-115(e): old and new operator sessions recognize the same command before current-policy checks', async t => {
  const f = await fixture(t, 'policy-rotation'), args = command(f, 'HELD', 'original');
  const first = probe(t, f, args, { point: 'line-appended', unavailable: true });
  assert.equal(answer(first.child, 4).status, 'WRITE_UNCONFIRMED');
  const replacement = await f.installOperator({ agent: 'operator-two', session: 'operator:two' });
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: replacement.session, reason: 'rotation' });
  const before = f.historyBytes();
  for (const signer of [f.operator, replacement]) {
    const replay = probe(t, f, command(f, 'HELD', 'original', { signer }));
    assertAlready(f, answer(replay.child), 'original', 0);
    assert.equal(JSON.parse(readFileSync(replay.control.signs)).signs, 0);
    assert.deepEqual(f.historyBytes(), before);
  }
  const fresh = probe(t, f, command(f, 'RELEASED', 'new-decision'));
  assert.equal(answer(fresh.child, 2).reason, 'RELAY_SIGNER');
  assert.equal(JSON.parse(readFileSync(fresh.control.signs)).signs, 0);
  assert.deepEqual(f.historyBytes(), before);
  assertNoRelayFiles(f);
});

test('AT-115(f,j): a recorded reschedule is found before expired-session and passed-deadline checks', async t => {
  const f = await fixture(t, 'passed-deadline'), deadline = Date.now() + 120_000;
  const args = command(f, 'RESCHEDULED', 'original', { expiresAt: deadline });
  const first = probe(t, f, args, { point: 'line-appended', unavailable: true });
  assert.equal(answer(first.child, 4).status, 'WRITE_UNCONFIRMED');
  const expiredAt = f.state().runtimeSessions.get(f.operator.session).expiresAt + 1;
  const before = f.historyBytes(), replay = probe(t, f, args, { now: expiredAt });
  assertAlready(f, answer(replay.child), 'original', 0);
  assert.equal(JSON.parse(readFileSync(replay.control.signs)).signs, 0);
  assert.deepEqual(f.historyBytes(), before);
  const fresh = probe(t, f, command(f, 'CANCELLED', 'new-decision'), { now: expiredAt });
  const refused = answer(fresh.child, 2);
  assert.equal(refused.status, 'REFUSED');
  assert.equal(refused.written, false);
  assert.equal(JSON.parse(readFileSync(fresh.control.signs)).signs, 0);
  assert.deepEqual(f.historyBytes(), before);
  assertNoRelayFiles(f);
});

for (const differentCommand of [false, true]) {
  test(`AT-115(${differentCommand ? 'd' : 'c'}): two real command processes share an id with ${differentCommand ? 'different' : 'identical'} content`, async t => {
    const f = await fixture(t, `two-processes-${differentCommand}`);
    const directory = tracked(mkdtempSync(join(tmpdir(), 'relay-two-signers-')));
    t.after(() => rmSync(directory, { recursive: true, force: true }));
    const release = join(directory, 'release'), entered = [join(directory, 'entered-a'), join(directory, 'entered-b')];
    const a = faultPreload(t, f.local.historyFile, { parkSign: { entered: entered[0], release } });
    const b = faultPreload(t, f.local.historyFile, { parkSign: { entered: entered[1], release } });
    const beforeRace = f.historyBytes();
    const first = startOps(t, command(f, 'HELD', 'concurrent'), a.path);
    const observed = [{ started: first, control: a, entered: entered[0] }];
    let gateError;
    try {
      // Let the first command finish its brief INIT/query lock tenures. It is
      // still parked before signing/appending, so the second snapshot has the
      // same head without racing the independent initialization boundary.
      await waitForMarkers([entered[0]]);
      const second = startOps(t, command(f, differentCommand ? 'CANCELLED' : 'HELD', 'concurrent'), b.path);
      observed.push({ started: second, control: b, entered: entered[1] });
      const markers = await waitForMarkers(entered);
      assert.deepEqual(f.historyBytes(), beforeRace, 'both prepared command signatures precede any history append');
      for (const marker of markers) assert.equal(marker.writerLockPresent, false,
        'the actual SIGN gate is outside the writer lock');
      gateDiagnostic(t, 'both-gates-reached', observed);
    }
    catch (error) { gateDiagnostic(t, 'gate-wait-failed', observed); gateError = error; }
    finally { writeFileSync(release, '{}'); }
    const finished = await Promise.all(observed.map(({ started }) => started.completed));
    gateDiagnostic(t, 'children-finished', observed);
    if (gateError !== undefined) throw gateError;
    const values = finished.map(child => {
      assert.equal(child.signal, null, child.stderr);
      assert.ok(child.status === 0 || (differentCommand && child.status === 2), child.stderr);
      return JSON.parse(child.stdout.trim());
    });
    assert.equal(values.filter(value => value.status === 'RECORDED').length, 1);
    if (differentCommand) {
      const loser = values.find(value => value.status === 'REFUSED');
      assert.equal(loser.reason, 'RELAY_COMMAND_ID_REUSED');
      assert.equal(loser.written, false);
    } else {
      assert.equal(values.filter(value => value.status === 'ALREADY_RECORDED').length, 1);
      assert.ok(finished.every(child => child.status === 0));
    }
    assert.equal(historyRows(f).filter(event => event.data.commandId === 'concurrent').length, 1);
    assert.equal(f.countCalls(), 0);
    assertNoRelayFiles(f);
  });
}

// AT-115(d) failed in 14 of 200 runs on a loaded Mac (a87ee1d and 28a2c2f alike) with "Unexpected end of JSON input": the test saw the SIGN-gate
// marker exist and parsed it while the parked command was still writing it (writeFileSync creates the file first). Both
// commands had parked correctly and finished correctly. The marker is now renamed into place whole, and the wait reads it
// only once it holds complete JSON. This row holds that window open deterministically.
test('AT-115 harness: a SIGN-gate marker that exists before its JSON is complete is waited for, never read half-written', async t => {
  const directory = tracked(mkdtempSync(join(tmpdir(), 'relay-marker-')));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const path = join(directory, 'entered-a'), marker = { pid: 1, writerLockPresent: false };
  writeFileSync(path, ''); // the window writeFileSync leaves between creating the file and writing its bytes
  let outcome;
  const waiting = waitForMarkers([path]).then(value => { outcome = { value }; }, error => { outcome = { error }; });
  await new Promise(resolve => setTimeout(resolve, 100));
  assert.equal(outcome, undefined, 'an empty marker is not read');
  writeFileSync(path, JSON.stringify(marker).slice(0, 9)); // a torn write
  await new Promise(resolve => setTimeout(resolve, 100));
  assert.equal(outcome, undefined, 'a partial marker is not read');
  writeFileSync(path, JSON.stringify(marker));
  await waiting;
  assert.deepEqual(outcome, { value: [marker] });
});

test('AT-115(g): a recorded command is found before the attempt-file check after dispatch began', async t => {
  const f = await fixture(t, 'dispatch-since-recording'), args = command(f, 'HELD', 'original');
  const first = probe(t, f, args, { point: 'line-appended', unavailable: true });
  assert.equal(answer(first.child, 4).status, 'WRITE_UNCONFIRMED');
  answer(ops(command(f, 'RELEASED', 'later-release')));
  f.persist();
  const gateway = await f.open({ relay: { expiresAfterMs: 60_000 } });
  const sent = await gateway.run('create_incident_ticket', relayTitle);
  assert.equal(f.countCalls(), 1, JSON.stringify(sent));
  assert.equal(existsSync(f.paths().attempt), true);
  await gateway.close();
  const before = f.historyBytes(), replay = probe(t, f, args);
  const original = row(f, 'original'), rowsSince = f.state().relays.get(f.operationId).seq - original.data.seq;
  assertAlready(f, answer(replay.child), 'original', rowsSince);
  assert.equal(JSON.parse(readFileSync(replay.control.signs)).signs, 0);
  assert.deepEqual(f.historyBytes(), before);
  assert.equal(f.countCalls(), 1);
  assertNoRelayFiles(f);
});

test('AT-115(i): exactly three moved-head signatures refuse, then an undisturbed repeat applies once', async t => {
  const f = await fixture(t, 'three-moved-heads'), args = command(f, 'HELD', 'original');
  const first = probe(t, f, args, { moveOnSign: {
    historyFile: f.local.historyFile, domain: f.local.domain, owner: f.local.owner, controller: f.local.controller, witness: false,
  } });
  const refused = answer(first.child, 2);
  assert.equal(refused.status, 'REFUSED');
  assert.equal(refused.reason, 'RELAY_STATE_CHANGED');
  assert.equal(refused.written, false);
  assert.equal(JSON.parse(readFileSync(first.control.signs)).signs, 3);
  assert.equal(row(f, 'original'), undefined);
  for (const id of ['moved:1', 'moved:2', 'moved:3']) assert.equal(f.state().agents.has(id), true);
  const second = answer(ops(args));
  assert.equal(second.status, 'RECORDED');
  assert.equal(second.written, true);
  assert.equal(historyRows(f).filter(event => event.data.commandId === 'original').length, 1);
  assertNoRelayFiles(f);
});

test('AT-107(a,e): an unknown landed intent is used as cancelled in both the same and a fresh gateway process', async t => {
  const f = await fixture(t, 'gateway-intent-retry', { seed: false });
  const ran = runGatewayChild(t, f, {
    fault: { point: 'line-appended', unavailable: true, armAtAwait: 'gateway/relay-await-001' },
    betweenArgs: command(f, 'CANCELLED', 'cancel-unknown-intent'),
  });
  const result = answer(ran.child);
  assert.equal(existsSync(ran.control.reached), true);
  assert.equal(result.first.reason, 'WRITE_UNCONFIRMED', JSON.stringify(result));
  assert.equal(result.second.reason, 'RELAY_CANCELLED', JSON.stringify(result));
  const fresh = answer(runGatewayChild(t, f).child);
  assert.equal(fresh.reason, 'RELAY_CANCELLED');
  assert.equal(f.state().events.filter(event => event.type === 'RELAY_INTENT_RECORDED' && event.data.intentId === f.operationId).length, 1);
  assert.equal(f.countCalls(), 0);
  assertNoRelayFiles(f);
});

test('AT-107(b,e): an unknown landed ANCHORED does not undo a hold; release permits one later send', async t => {
  const f = await fixture(t, 'gateway-anchored-retry');
  f.persist();
  const ran = runGatewayChild(t, f, {
    fault: { point: 'line-appended', unavailable: true, armAtAwait: 'gateway/relay-await-003' },
    betweenArgs: command(f, 'HELD', 'hold-unknown-anchor'),
  });
  const result = answer(ran.child);
  assert.equal(existsSync(ran.control.reached), true);
  assert.equal(result.first.reason, 'WRITE_UNCONFIRMED', JSON.stringify(result));
  assert.equal(result.second.reason, 'RELAY_HELD');
  const fresh = answer(runGatewayChild(t, f).child);
  assert.equal(fresh.reason, 'RELAY_HELD');
  assert.equal(f.countCalls(), 0);
  assert.equal(f.state().events.filter(event => event.type === 'RELAY_RESULT_RECORDED' && event.data.intentId === f.operationId).length, 1);
  answer(ops(command(f, 'RELEASED', 'release-held-anchor')));
  const sent = answer(runGatewayChild(t, f).child);
  assert.equal(f.countCalls(), 1, JSON.stringify(sent));
  assert.equal(f.state().events.filter(event => event.type === 'RELAY_RESULT_RECORDED' && event.data.intentId === f.operationId).length, 1);
  assertNoRelayFiles(f);
});

test('AT-107(c,e): a failed EXPIRED is decided again after reschedule, with no stale expiry or in-memory outcome', async t => {
  const f = await fixture(t, 'gateway-expiry-retry'), expiredNow = f.state().relays.get(f.operationId).expiresAt + 1;
  f.persist();
  const ran = runGatewayChild(t, f, {
    runNow: expiredNow,
    fault: { point: 'before-append', armAtAwait: 'gateway/relay-await-002' },
    betweenArgs: command(f, 'RESCHEDULED', 'extend-after-unknown', { expiresAt: Date.now() + 180_000 }),
  });
  const result = answer(ran.child);
  assert.equal(existsSync(ran.control.reached), true, 'fault struck the first run sweep in the explicit post-open fault window');
  assert.equal(result.first.reason, 'WRITE_UNCONFIRMED', JSON.stringify(result));
  assert.equal(f.countCalls(), 1, JSON.stringify(result.second));
  assert.equal(historyRows(f).filter(event => event.data.kind === 'EXPIRED').length, 0);
  assert.equal(f.state().relays.get(f.operationId).status, 'ANCHORED');
  assertNoRelayFiles(f);
});

test('AT-107(d): a sweep snapshot of EXPIRED loses to a reschedule and writes no stale row', { timeout: 20_000 }, async t => {
  const f = await fixture(t, 'gateway-expiry-race'), chain = f.state().relays.get(f.operationId);
  let release, entered;
  const gate = new Promise(resolve => { release = resolve; });
  const signing = new Promise(resolve => { entered = resolve; });
  t.after(() => release());
  const opening = f.open({ relay: { expiresAfterMs: 60_000 },
    local: { ...f.local, now: () => chain.expiresAt + 1 },
    connectorSigner: { session: f.connectorSigner.session, async signHash(hash) {
      entered(); await gate; return f.connectorSigner.signHash(hash);
    } },
  });
  await Promise.race([signing, opening.then(() => assert.fail('open completed before the expiry SIGN gate'))]);
  const deadline = Date.now() + 180_000;
  try { assert.equal(answer(ops(command(f, 'RESCHEDULED', 'reschedule-wins', { expiresAt: deadline }))).status, 'RECORDED'); }
  finally { release(); }
  const gateway = await opening;
  await gateway.close();
  assert.equal(historyRows(f).filter(event => event.data.kind === 'EXPIRED').length, 0);
  assert.equal(f.state().relays.get(f.operationId).status, 'PENDING');
  assert.equal(f.state().relays.get(f.operationId).expiresAt, deadline);
  assert.equal(f.countCalls(), 0);
  assertNoRelayFiles(f);
});


// The injected POST/CUT work happens in each spawned command, never in this
// parent process. Each cell owns a real pending chain and a fresh command id.
for (const kind of ['CANCELLED', 'RESCHEDULED', 'HELD', 'RELEASED']) {
  for (const fault of ['POST', 'line-appended', 'before-append']) {
    test(`AT-060: spawned ${kind} with ${fault} reports its actual append outcome`, async t => {
      const f = await fixture(t, `matrix-${kind}-${fault}`), commandId = `matrix:${kind}:${fault}`;
      if (kind === 'RELEASED') answer(ops(command(f, 'HELD', 'prepare')));
      const expiresAt = Date.now() + 120_000, before = f.historyBytes();
      const attempted = probe(t, f, command(f, kind, commandId, { expiresAt }),
        fault === 'POST' ? { postAppend: true } : { point: fault });
      const result = answer(attempted.child, fault === 'line-appended' ? 0 : 4);
      assert.equal(existsSync(attempted.control.reached), true, 'the actual child reached its requested fault');
      assert.equal(result.status, { POST: 'COMMITTED_WITH_FINDING', 'line-appended': 'RECORDED', 'before-append': 'WRITE_UNCONFIRMED' }[fault]);
      assert.equal(result.written, fault === 'before-append' ? 'UNKNOWN' : true);
      assert.equal(result.commandId, commandId);
      assert.equal(result.eventId, relayCommandRowId(f.operationId, commandId));
      assert.ok(result.relay, 'every cell carries the relay view');
      const recorded = historyRows(f).filter(event => event.data.commandId === commandId);
      assert.equal(recorded.length, fault === 'before-append' ? 0 : 1);
      if (fault === 'before-append') assert.deepEqual(f.historyBytes(), before);
      else {
        assert.notDeepEqual(f.historyBytes(), before);
        assert.equal(recorded[0].id, result.eventId);
        assert.equal(result.relay.seq, recorded[0].data.seq);
        if (kind === 'CANCELLED') assert.equal(result.relay.status, 'CANCELLED');
        if (kind === 'HELD' || kind === 'RELEASED') assert.equal(result.relay.held, kind === 'HELD');
        if (kind === 'RESCHEDULED') assert.equal(result.relay.expiresAt, expiresAt);
      }
      assert.equal(f.countCalls(), 0);
      assert.equal(existsSync(f.config.storage), true, 'storage is still present for the N0 assertion');
      assertNoRelayFiles(f);
    });
  }
}

test('AT-099(b): spawned cancel stays UNKNOWN when its own post-write view fails, then the exact repeat is already recorded', async t => {
  const f = await fixture(t, 'unknown-cancel-view'), commandId = 'unknown-cancel', args = command(f, 'CANCELLED', commandId);
  const attempted = probe(t, f, args, { point: 'line-appended', unavailable: true });
  const unknown = answer(attempted.child, 4);
  assert.equal(existsSync(attempted.control.reached), true);
  assert.equal(unknown.status, 'WRITE_UNCONFIRMED');
  assert.equal(unknown.written, 'UNKNOWN');
  assert.equal(unknown.commandId, commandId);
  assert.equal(unknown.eventId, relayCommandRowId(f.operationId, commandId));
  assert.equal(historyRows(f).filter(event => event.id === unknown.eventId).length, 1);
  const before = f.historyBytes(), repeated = probe(t, f, args);
  assertAlready(f, answer(repeated.child), commandId, 0);
  assert.deepEqual(f.historyBytes(), before);
  assert.equal(JSON.parse(readFileSync(repeated.control.signs)).signs, 0);
  assert.equal(f.countCalls(), 0);
  assert.equal(existsSync(f.config.storage), true, 'storage is still present for the N0 assertion');
  assertNoRelayFiles(f);
});

test('AT-099(c) classifier component: a genuinely uncertain Core error without a candidate id remains UNKNOWN with null', () => {
  const error = new IronTrellisError('WRITE_UNCONFIRMED', true, 'test writer supplied no candidate id');
  assert.equal(error.mayHaveCommitted, true);
  assert.equal(error.detail, undefined);
  assert.deepEqual(classifyRelayWrite(error), { kind: 'UNKNOWN', eventId: null });
  // This is the actual published classifier. The caller no-reread branch is a
  // separate obligation; this assertion does not claim to execute that caller.
});

for (const kind of ['CANCELLED', 'HELD']) {
  for (const closeFailure of [true, false]) {
    test(`AT-101(${closeFailure ? 'a' : 'b'}): spawned ${kind} ${closeFailure ? 'retains its committed row when close flush fails' : 'returns the new state without a post-append history read'}`, async t => {
      const f = await fixture(t, `after-append-${kind}-${closeFailure}`), commandId = `close:${kind}:${closeFailure}`;
      const attempted = probe(t, f, command(f, kind, commandId), { closeFlush: closeFailure });
      const result = answer(attempted.child, closeFailure ? 4 : 0);
      assert.equal(result.status, closeFailure ? 'COMMITTED_WITH_FINDING' : 'RECORDED');
      assert.equal(result.written, true);
      assert.equal(result.commandId, commandId);
      assert.equal(result.eventId, relayCommandRowId(f.operationId, commandId));
      if (closeFailure) {
        assert.deepEqual(JSON.parse(readFileSync(attempted.control.reached)), { point: 'close-flush', code: 'AT101_CLOSE_FLUSH' });
        assert.equal(result.finding, 'AT101_CLOSE_FLUSH');
      }
      const trace = JSON.parse(readFileSync(attempted.control.signs));
      assert.equal(trace.appendObserved, true, 'the child trace saw the actual line-appended boundary');
      if (!closeFailure) assert.equal(trace.historyReadsAfterAppend, 0, 'no physical history read after the append');
      const found = historyRows(f).filter(event => event.data.commandId === commandId);
      assert.equal(found.length, 1);
      assert.equal(found[0].id, result.eventId);
      assert.equal(result.relay.seq, found[0].data.seq);
      if (kind === 'CANCELLED') assert.equal(result.relay.status, 'CANCELLED');
      else assert.equal(result.relay.held, true);
      assert.equal(f.countCalls(), 0);
      assert.equal(existsSync(f.config.storage), true, 'storage is still present for the N0 assertion');
      assertNoRelayFiles(f);
    });
  }
}

// A real separate process retains the public store's writer lock throughout the
// command. This control must stay bounded without releasing that lock early.
test('AT-115 writer-lock contrast: a spawned operator gives a bounded STORE_BUSY failure without appending while another process retains the writer lock', { timeout: 25_000 }, async t => {
  const f = await fixture(t, 'retained-real-writer-lock'), directory = tracked(mkdtempSync(join(tmpdir(), 'relay-lock-holder-')));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const entered = join(directory, 'entered.json'), release = join(directory, 'release'), driver = join(directory, 'holder.mjs');
  writeFileSync(driver, `
import fs from 'node:fs';
import { openHistoryStore } from ${JSON.stringify(CORE_INDEX)};
const store = openHistoryStore(${JSON.stringify(f.local.historyFile)}, { witness: false });
try {
  store.withExclusiveWriter(() => {
    fs.writeFileSync(${JSON.stringify(entered)}, JSON.stringify({ pid: process.pid, locked: true }));
    const limit = performance.now() + 15000;
    while (!fs.existsSync(${JSON.stringify(release)})) {
      if (performance.now() >= limit) throw new Error('test lock holder was not released');
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10);
    }
  });
} finally { store.close(); }
`, { mode: 0o600 });
  const holder = spawn(process.execPath, [driver], { stdio: ['ignore', 'pipe', 'pipe'] });
  let stdout = '', stderr = '';
  holder.stdout.setEncoding('utf8'); holder.stderr.setEncoding('utf8');
  holder.stdout.on('data', value => { stdout += value; });
  holder.stderr.on('data', value => { stderr += value; });
  const completed = new Promise((resolve, reject) => {
    holder.once('error', reject);
    holder.once('close', (status, signal) => resolve({ status, signal, stdout, stderr }));
  });
  t.after(() => { if (holder.exitCode === null && holder.signalCode === null) holder.kill('SIGKILL'); });
  try {
    await waitForFiles([entered]);
    assert.equal(existsSync(f.local.historyFile + '.writer-lock'), true);
    const before = f.historyBytes(), start = performance.now();
    const result = answer(ops(command(f, 'HELD', 'blocked-by-real-writer'), { timeout: 10_000 }), 2);
    const elapsedMs = performance.now() - start;
    assert.equal(result.status, 'HALTED');
    assert.equal(result.reason, 'STORE_BUSY');
    assert.equal(result.written, false);
    assert.ok(elapsedMs < 10_000, 'command fails within the bound while the holder stays locked');
    assert.equal(holder.exitCode, null);
    assert.equal(existsSync(f.local.historyFile + '.writer-lock'), true);
    assert.deepEqual(f.historyBytes(), before);
    t.diagnostic('AT115_REAL_HELD_LOCK ' + JSON.stringify({ elapsedMs, status: result.status, reason: result.reason,
      holderStillRunning: holder.exitCode === null, writerLockStillPresent: true, historyBytesUnchanged: true }));
  } finally { writeFileSync(release, 'release'); }
  const closed = await completed;
  assert.equal(closed.signal, null, closed.stderr);
  assert.equal(closed.status, 0, closed.stderr + closed.stdout);
  assert.equal(row(f, 'blocked-by-real-writer'), undefined);
  assert.equal(existsSync(f.config.storage), true, 'storage is still present for the N0 assertion');
  assertNoRelayFiles(f);
});
