// Only the two previously missing AT115 CLI assertions. Existing healthy replay,
// expiry/deadline, race and kill cases remain in their original pinned evidence.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { relayCommandRowId } from '@ramex-labs/irontrellis';
import { openRelayOperator, relayCodeMessage } from '@ramex-labs/irontrellis/adapter';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';

const OPS = fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url));
const SEAMS = new URL('../../core/test/support/seams-live.mjs', import.meta.url).href;
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const relayRows = f => f.state().events.filter(event => event.data.intentId === f.operationId
  && ['RELAY_INTENT_RECORDED', 'RELAY_COMPENSATION_RECORDED', 'RELAY_RESULT_RECORDED'].includes(event.type));
const commandRows = (f, commandId) => f.state().events.filter(event => event.id === relayCommandRowId(f.operationId, commandId));

function n0(f) {
  const visit = directory => {
    assert.equal(fs.existsSync(directory), true, 'N0 inspects live storage before cleanup');
    for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
      assert.equal(entry.name.includes('relay'), false, `N0: ${join(directory, entry.name)}`);
      if (entry.isDirectory()) visit(join(directory, entry.name));
    }
  };
  visit(f.config.storage);
}

async function fixture(t, label) {
  const f = await relayStorageFixture(t, { label }), operator = await f.installOperator();
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session,
    operatorSession: operator.session, reason: 'cli115-boundary' });
  // Keep the pending relay's deadline later than the operator's expiry. The
  // expired-session test must not accidentally exercise a deadline guard.
  const gateway = await f.open({ relay: { expiresAfterMs: 2 * 86_400_000 } });
  const seeded = await gateway.run('create_incident_ticket', relayTitle);
  assert.equal(seeded.status, 'NOT_DISPATCHED', JSON.stringify(seeded)); assert.equal(seeded.reason, 'DELAYED');
  await gateway.close();
  const state = f.state(), chain = state.relays.get(f.operationId), session = state.runtimeSessions.get(operator.session);
  assert.equal(chain.status, 'PENDING'); assert.equal(chain.seq, 0); assert.equal(chain.held, false);
  assert.ok(chain.expiresAt > session.expiresAt); assert.equal(f.countCalls(), 0);
  assert.equal(fs.existsSync(f.paths().attempt), false); assert.equal(fs.existsSync(f.requestPath()), true);
  return { ...f, operator, tick: Math.max(Date.now(), state.head.canonicalTime) };
}

function command(f, name, commandId) {
  return [name, '--config', f.configFile, '--operation', f.operationId, '--command-id', commandId,
    '--operator-session', f.operator.session, '--operator-key', f.operator.keyFile, '--reason', 'cli115-boundary'];
}

// This is test-side observation/fault injection in the actual spawned CLI, using
// the existing live CUT. No product seam, environment switch or mock writer.
function runCLI(f, args, { label, now = f.tick, unknownAfterAppend = false }) {
  const preload = join(f.directory, `${label}.preload.mjs`), observed = join(f.directory, `${label}.observed.json`);
  const code = `
import fs from 'node:fs';
import crypto from 'node:crypto';
import { syncBuiltinESMExports } from 'node:module';
import { STORE_CUT } from ${JSON.stringify(SEAMS)};
Date.now = () => ${JSON.stringify(now)};
const history = ${JSON.stringify(f.local.historyFile)};
const output = ${JSON.stringify(observed)};
const original = { openSync: fs.openSync, readSync: fs.readSync, readFileSync: fs.readFileSync, closeSync: fs.closeSync, writeFileSync: fs.writeFileSync };
const descriptors = new Map();
let signs = 0, returnedSigns = 0, cutHits = 0, failedRereads = 0, armed = false;
const nativeSign = crypto.sign;
crypto.sign = (...args) => { signs++; const result = nativeSign(...args); returnedSigns++; return result; };
function read(path) {
  if (armed && typeof path === 'string' && (path === history || path.startsWith(history + '.state') || path === history + '.head')) {
    failedRereads++;
    throw Object.assign(new Error('test: actual landed hold reread unavailable'), { code: 'EIO' });
  }
}
fs.openSync = (path, ...args) => { read(path); const fd = original.openSync(path, ...args); descriptors.set(fd, path); return fd; };
fs.readSync = (fd, ...args) => { read(descriptors.get(fd)); return original.readSync(fd, ...args); };
fs.readFileSync = (path, ...args) => { read(typeof path === 'number' ? descriptors.get(path) : path); return original.readFileSync(path, ...args); };
fs.closeSync = fd => { descriptors.delete(fd); return original.closeSync(fd); };
syncBuiltinESMExports();
${unknownAfterAppend ? `STORE_CUT.hook = name => {
  if (name !== 'line-appended') return;
  delete STORE_CUT.hook; cutHits++; armed = true;
  throw Object.assign(new Error('test: actual landed hold append uncertainty'), { code: 'EIO' });
};` : ''}
process.on('exit', code => original.writeFileSync(output, JSON.stringify({ pid: process.pid, exit: code,
  now: Date.now(), signs, returnedSigns, cutHits, failedRereads })));
`;
  fs.writeFileSync(preload, code, { mode: 0o600 });
  const argv = [process.execPath, '--import', pathToFileURL(preload).href, OPS, ...args];
  const child = spawnSync(argv[0], argv.slice(1), { encoding: 'utf8', timeout: 30_000 });
  return { argv, pid: child.pid, status: child.status, signal: child.signal,
    ...(child.error === undefined ? {} : { error: { name: child.error.name, message: child.error.message, code: child.error.code } }),
    stdout: child.stdout, stderr: child.stderr,
    observationPresent: fs.existsSync(observed),
    ...(fs.existsSync(observed) ? { observation: JSON.parse(fs.readFileSync(observed, 'utf8')) } : {}) };
}

function parse(child, expectedExit) {
  assert.equal(Object.hasOwn(child, 'error'), false, JSON.stringify(child));
  assert.equal(child.signal, null, child.stderr); assert.equal(child.status, expectedExit, child.stderr + child.stdout);
  assert.equal(child.observationPresent, true, 'the actual process exit records zero counts explicitly');
  assert.equal(child.observation.pid, child.pid); assert.equal(child.observation.exit, expectedExit);
  return JSON.parse(child.stdout.trim());
}
function facts(t, label, f, before, child, extra = {}) {
  const after = f.historyBytes(), state = f.state();
  t.diagnostic('AT115_BOUNDARY_JSON_BASE64 ' + Buffer.from(JSON.stringify({ label, child,
    historyBeforeBase64: before.toString('base64'), historyAfterBase64: after.toString('base64'),
    historyBeforeSha256: digest(before), historyAfterSha256: digest(after), historyBytesUnchanged: before.equals(after),
    H: state.events.length, U: f.countCalls(), A: fs.existsSync(f.paths().attempt),
    relay: state.relays.get(f.operationId), actualRelayRows: relayRows(f).map(event => ({
      id: event.id, type: event.type, timestamp: event.timestamp, data: event.data })), ...extra })).toString('base64'));
}

function expectedCurrentRelay(f, state) {
  const chain = state.relays.get(f.operationId), waiting = relayCodeMessage('queue', 'WAITING_ANCHOR');
  return { intentId: f.operationId, status: 'PENDING', held: false, reasonCode: 'WAITING_ANCHOR',
    reason: waiting.message, nextStep: waiting.nextStep, target: chain.target, expiresAt: chain.expiresAt,
    remainingMs: chain.expiresAt - f.tick, seq: 250, lastRecordPosition: chain.lastPosition,
    lastEventId: chain.lastEventId, admissionPosition: chain.anchoredPosition, storageId: chain.storageId,
    storageState: 'CURRENT', attemptPresent: false, liveReason: null, liveReasonAt: null,
    remedies: [{ name: 'cancel', command: `irontrellis-mcp-ops relay-cancel --config <gateway.json> --operation ${f.operationId} --command-id <new-id> --reason <identifier> --operator-session <session> --operator-key <file>` }],
    remedyNote: 'RELAY_CHAIN_FULL' };
}

test('AT-115(j) CLI: a recorded hold is found at seq250 before the chain bound without signing', { timeout: 120_000 }, async t => {
  const f = await fixture(t, 'cli115-seq250'), commandId = 'hold:original';
  const args = command(f, 'relay-hold', commandId), beforeHold = f.historyBytes();
  const first = runCLI(f, args, { label: 'original-hold-unknown', unknownAfterAppend: true });
  facts(t, 'seq250:original-hold', f, beforeHold, first);
  const unknown = parse(first, 4), original = commandRows(f, commandId);
  assert.equal(unknown.status, 'WRITE_UNCONFIRMED'); assert.equal(unknown.written, 'UNKNOWN');
  assert.equal(unknown.eventId, relayCommandRowId(f.operationId, commandId));
  assert.equal(original.length, 1); assert.equal(original[0].type, 'RELAY_COMPENSATION_RECORDED');
  assert.equal(original[0].data.kind, 'HELD'); assert.equal(original[0].data.seq, 1);
  assert.equal(first.observation.cutHits, 1); assert.ok(first.observation.failedRereads > 0);
  assert.equal(first.observation.signs, 1); assert.equal(first.observation.returnedSigns, 1);
  assert.equal(f.countCalls(), 0); n0(f);

  let setupSigns = 0, setupReturns = 0;
  const setupRows = [], handle = await openRelayOperator({ historyFile: f.local.historyFile, domain: f.local.domain,
    owner: f.local.owner, controller: f.local.controller, session: f.operator.session, now: () => f.tick,
    storageBinding: f.binding(), signHash: async hash => {
      setupSigns++; const signature = await f.operator.signHash(hash); setupReturns++; return signature;
    } }, { dispatchNotStarted: f.hostDispatchNotStarted });
  try {
    for (let seq = 2; seq <= 250; seq++) {
      const id = `fill:${seq}`, kind = seq % 2 === 0 ? 'RELEASED' : 'HELD';
      const result = await handle.record({ intentId: f.operationId, kind, commandId: id, reason: 'cli115-boundary' });
      assert.equal(result.alreadyRecorded, false); assert.equal(result.eventId, relayCommandRowId(f.operationId, id));
      setupRows.push({ seq, kind, commandId: id, eventId: result.eventId });
    }
  } finally { await handle.close(); }
  const state = f.state(), chain = state.relays.get(f.operationId), rows = relayRows(f);
  t.diagnostic('AT115_SETUP_JSON ' + JSON.stringify({ seq: chain.seq, held: chain.held, relayRows: rows.length,
    compensationRows: rows.filter(event => event.type === 'RELAY_COMPENSATION_RECORDED').length,
    setupSigns, setupReturns, setupRows }));
  assert.equal(setupSigns, 249); assert.equal(setupReturns, 249); assert.equal(setupRows.length, 249);
  assert.equal(new Set(setupRows.map(row => row.eventId)).size, 249);
  assert.equal(chain.seq, 250); assert.equal(chain.held, false); assert.equal(chain.status, 'PENDING');
  assert.equal(rows.length, 251); assert.equal(rows.filter(event => event.type === 'RELAY_COMPENSATION_RECORDED').length, 250);
  for (const setup of setupRows) {
    const actual = state.events.find(event => event.id === setup.eventId);
    assert.ok(actual); assert.equal(actual.data.seq, setup.seq); assert.equal(actual.data.kind, setup.kind);
    assert.equal(actual.data.commandId, setup.commandId);
  }
  assert.equal(state.runtimeSessions.get(f.operator.session).expiresAt > f.tick, true);
  assert.equal(chain.expiresAt > f.tick, true);
  const before = f.historyBytes(), originalPosition = state.events.findIndex(event => event.id === original[0].id);
  const repeated = runCLI(f, args, { label: 'repeat-at-seq250' });
  facts(t, 'seq250:repeat', f, before, repeated, { original: { id: original[0].id,
    position: originalPosition, seq: 1, timestamp: original[0].timestamp }, setupSigns, setupReturns, setupRows });
  const result = parse(repeated, 0);
  assert.deepEqual(result, { status: 'ALREADY_RECORDED', kind: 'HELD', operationId: f.operationId, commandId,
    eventId: original[0].id, written: false, recorded: { position: originalPosition, seq: 1, at: original[0].timestamp },
    rowsSince: 249, relay: expectedCurrentRelay(f, state), ...relayCodeMessage('command', 'ALREADY_RECORDED') });
  assert.equal(repeated.observation.signs, 0); assert.equal(repeated.observation.returnedSigns, 0);
  assert.equal(repeated.observation.cutHits, 0); assert.equal(repeated.observation.failedRereads, 0);
  assert.deepEqual(f.historyBytes(), before); assert.deepEqual(f.state().head, state.head);
  assert.equal(commandRows(f, commandId).length, 1); assert.equal(relayRows(f).length, 251);
  assert.deepEqual(f.state().relays.get(f.operationId), chain);
  assert.equal(f.countCalls(), 0); assert.equal(fs.existsSync(f.paths().attempt), false); n0(f);
});

test('AT-115(f) CLI: a new command with an expired operator refuses exactly RUNTIME_NOT_CURRENT before signing', { timeout: 30_000 }, async t => {
  const f = await fixture(t, 'cli115-expired-new'), state = f.state();
  const session = state.runtimeSessions.get(f.operator.session), expiredNow = session.expiresAt + 1;
  assert.ok(expiredNow >= state.head.canonicalTime); assert.ok(expiredNow < state.relays.get(f.operationId).expiresAt);
  const before = f.historyBytes(), commandId = 'new:after-expiry';
  assert.equal(commandRows(f, commandId).length, 0);
  const fresh = runCLI(f, command(f, 'relay-cancel', commandId), { label: 'expired-new-cancel', now: expiredNow });
  facts(t, 'expired-session:new-command', f, before, fresh, { sessionExpiresAt: session.expiresAt, expiredNow });
  const refused = parse(fresh, 2);
  assert.equal(refused.status, 'REFUSED'); assert.equal(refused.reason, 'RUNTIME_NOT_CURRENT');
  assert.equal(refused.written, false); assert.equal(refused.commandId, commandId); assert.equal(refused.operationId, f.operationId);
  assert.equal(fresh.observation.signs, 0); assert.equal(fresh.observation.returnedSigns, 0);
  assert.equal(fresh.observation.cutHits, 0); assert.equal(fresh.observation.failedRereads, 0);
  assert.deepEqual(f.historyBytes(), before); assert.deepEqual(f.state().head, state.head);
  assert.deepEqual(f.state().relays.get(f.operationId), state.relays.get(f.operationId));
  assert.equal(commandRows(f, commandId).length, 0); assert.equal(relayRows(f).length, 1);
  assert.equal(f.countCalls(), 0); assert.equal(fs.existsSync(f.paths().attempt), false); n0(f);
});

test('an operator session that ended: the next step names the owner, a new session and its policy, not a check that shows nothing wrong', { timeout: 30_000 }, async t => {
  const f = await fixture(t, 'ended-next-step'), expiredNow = f.state().runtimeSessions.get(f.operator.session).expiresAt + 1;
  assert.equal(parse(runCLI(f, command(f, 'relay-hold', 'hold:friday'), { label: 'ended-hold' }), 0).status, 'RECORDED');
  const before = f.historyBytes(), refused = parse(runCLI(f, command(f, 'relay-release', 'release:monday'), { label: 'ended-release', now: expiredNow }), 2);
  assert.equal(refused.status, 'REFUSED'); assert.equal(refused.reason, 'RUNTIME_NOT_CURRENT'); assert.equal(refused.written, false);
  assert.match(refused.nextStep, /^The operator session given is no longer current: /);
  assert.match(refused.nextStep, /The owner admits a new operator session .* sets a relay policy that names it\..* setRelayPolicy/);
  assert.doesNotMatch(refused.nextStep, /irontrellis verify|relay-queue/);
  assert.deepEqual(f.historyBytes(), before); assert.equal(f.countCalls(), 0);
});
