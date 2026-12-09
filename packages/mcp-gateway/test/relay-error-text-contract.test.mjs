// The finite AT081 corrections: two Gateway-origin command keys and the three
// history-HALT render sites. Native local histories only; no whole-AT081 claim.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { openHistoryStore } from '@ramex-labs/irontrellis';
import { RELAY_CODES, relayLogDataOf } from '@ramex-labs/irontrellis/adapter';
import { relayCancel, relayQueue } from '../dist/operations.js';
import { readGatewayConfig } from '../dist/config.js';
import { buildRelayQueue } from '../dist/relay-queue.js';
import { algorithmFor } from '../dist/data.js';
import { relayStorageFixture, retainRelayOperation } from './support/relay-storage-fixture.mjs';
import { openRelayProducer } from '../../core/test/support/relay-fixture.mjs';

const OPS = fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url));
const refusalStep = 'Run irontrellis verify, then relay-queue --operation <id>, and decide again from what they show.';
const haltSteps = {
  INVALID_HISTORY: 'Verify the history. Restore it from a snapshot if it is damaged.',
  ROLLBACK_DETECTED: 'Verify the history and its pinned head (irontrellis verify). Accept a rollback only if you know why events are missing.',
  READ_UNAVAILABLE: 'Run irontrellis verify and follow what it reports.',
};
function command(f, operator, extra = {}) {
  return { configFile: f.configFile, operationId: f.operationId, commandId: 'at081:command',
    operatorSession: operator.session, operatorKey: operator.keyFile, reason: 'ops:at081', ...extra };
}
function refused(result, code) {
  assert.equal(result.status, 'REFUSED'); assert.equal(result.reason, code); assert.equal(result.written, false);
  assert.equal(result.message, `The history refused this write (${code}). Nothing was written.`);
  assert.equal(result.nextStep, refusalStep);
  assert.equal(Object.hasOwn(RELAY_CODES.command, code), true, 'the actual Gateway-origin code is an explicit command key');
  assert.deepEqual(RELAY_CODES.command[code], { message: result.message, nextStep: result.nextStep });
}
function halted(text, error) {
  let reason;
  if (error.code === 'INVALID_HISTORY') {
    assert.match(error.message, /^record \d+: record integrity check failed$/);
    reason = error.message;
  } else reason = error.code === 'ROLLBACK_DETECTED'
    ? 'the history is behind a head already seen (rollback)' : 'the history could not be read';
  assert.equal(text.message, `The history cannot be used: ${reason}. Nothing was written or sent.`);
  assert.equal(text.detail ?? text.reason, reason, 'E11 uses the same bounded reason in every public field');
  assert.equal(text.nextStep, haltSteps[error.code]);
  assert.doesNotMatch(text.message, /refused this write/);
}
function coreOpenFailure(historyFile) {
  let failure;
  try { const store = openHistoryStore(historyFile); try { store.state(); } finally { store.close(); } }
  catch (error) { failure = error; }
  assert.ok(failure, 'Core actually refuses this history'); return failure;
}

test('AT081: unknown operator session preserves RUNTIME_NOT_CURRENT and its existing command wording as an explicit key', async t => {
  const f = await relayStorageFixture(t, { label: 'at081-session' }), operator = await f.installOperator();
  const before = f.historyBytes();
  const result = await relayCancel(command(f, operator, { operatorSession: 'not-admitted' }));
  console.log(JSON.stringify({ case: 'command-runtime', ...result }));
  refused(result, 'RUNTIME_NOT_CURRENT');
  assert.deepEqual(f.historyBytes(), before); assert.equal(f.countCalls(), 0);
});

test('E11 projection: unknown/raw path text cannot become a HALT reason or message', () => {
  for (const [code, reason] of [['READ_UNAVAILABLE', 'the history could not be read'],
    ['ROLLBACK_DETECTED', 'the history is behind a head already seen (rollback)'],
    ['INVALID_HISTORY', 'the history failed verification'], ['UNRECOGNIZED', 'the history could not be read']]) {
    const raw = '/private/test-history/raw-detail-' + 'x'.repeat(400);
    const failure = Object.assign(new Error(raw), { code, detail: { reason: raw } });
    const queue = buildRelayQueue({ now: () => 123, read() { throw failure; } }, {});
    assert.equal(queue.health, 'HALTED'); assert.equal(queue.halt.code, code);
    assert.equal(queue.halt.reason, reason);
    assert.equal(queue.halt.message, `The history cannot be used: ${reason}. Nothing was written or sent.`);
    assert.ok(!JSON.stringify(queue).includes(raw));
    assert.deepEqual(queue.rows, []); assert.equal(queue.next, null);
  }
});

test('AT081: valid per-call metadata without storage preserves command/CLI PROFILE_MISMATCH wording as an explicit key', async t => {
  const f = await relayStorageFixture(t, { label: 'at081-profile' }), original = readFileSync(f.configFile);
  const config = JSON.parse(original), before = f.historyBytes();
  const { operations, storage, storageId, storageSlot, ...rest } = config;
  try {
    writeFileSync(f.configFile, JSON.stringify({ ...rest, mode: 'per-call', tools: [] }), { mode: 0o600 });
    assert.equal(readGatewayConfig(f.configFile).storage, undefined, 'valid metadata reaches relayContext');
    const result = await relayCancel(command(f, { session: 'not-needed', keyFile: f.configFile }));
    console.log(JSON.stringify({ case: 'command-profile', ...result }));
    refused(result, 'PROFILE_MISMATCH');
    const child = spawnSync(process.execPath, [OPS, 'relay-queue', '--config', f.configFile], { encoding: 'utf8', timeout: 10_000 });
    assert.equal(child.error, undefined); assert.equal(child.signal, null); assert.equal(child.status, 2, child.stdout + child.stderr);
    assert.equal(child.stderr, '');
    const cli = JSON.parse(child.stdout); assert.equal(cli.reason, 'PROFILE_MISMATCH');
    assert.equal(cli.message, result.message); assert.equal(cli.nextStep, result.nextStep);
    assert.deepEqual(f.historyBytes(), before); assert.equal(f.countCalls(), 0);
  } finally { writeFileSync(f.configFile, original, { mode: 0o600 }); }
});

for (const code of ['INVALID_HISTORY', 'ROLLBACK_DETECTED']) {
  test(`AT081: queue-open and operator history HALT preserve ${code}, Core public text and its specific remedy`, async t => {
    const f = await relayStorageFixture(t, { label: `at081-${code.toLowerCase()}` }), operator = await f.installOperator();
    await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'at081:history' });
    const original = f.historyBytes(), pinPath = f.local.historyFile + '.head', pin = readFileSync(pinPath);
    const damaged = code === 'INVALID_HISTORY'
      ? Buffer.from(original.toString().replace('at081:history', 'at081:History'))
      : Buffer.from(original.toString().trimEnd().split('\n').slice(0, -1).join('\n') + '\n');
    assert.notDeepEqual(damaged, original);
    try {
      writeFileSync(f.local.historyFile, damaged);
      const error = coreOpenFailure(f.local.historyFile); assert.equal(error.code, code);
      const queue = await relayQueue({ historyFile: f.local.historyFile });
      const result = await relayCancel(command(f, operator));
      console.log(JSON.stringify({ case: `history-${code}`, queue, command: result }));
      assert.equal(queue.health, 'HALTED'); assert.equal(queue.halt.code, code);
      assert.deepEqual(queue.rows, []); assert.equal(queue.next, null); assert.equal(queue.truncated, false);
      halted(queue.halt, error);
      assert.equal(result.status, 'HALTED'); assert.equal(result.reason, code); assert.equal(result.written, false);
      halted(result, error);
      assert.deepEqual(f.historyBytes(), damaged, 'neither HALT path appends'); assert.equal(f.countCalls(), 0);
    } finally {
      writeFileSync(f.local.historyFile, original); writeFileSync(pinPath, pin, { mode: 0o600 });
    }
  });
}

test('AT081: a later real Core read failure discards the queue view and uses the default history-HALT remedy', async t => {
  const f = await relayStorageFixture(t, { label: 'at081-read' });
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: null, reason: 'ops:at081' });
  const operation = retainRelayOperation(f, 'at081:read');
  const producer = await openRelayProducer({ ...f, storageBinding: f.binding(), relayDispatchNotStarted: f.hostDispatchNotStarted });
  try { await producer.seedPending(operation, { target: `anchor:${f.manifest.chain.id}`, expiresAt: Date.now() + 60_000 }); }
  finally { await producer.shared.close(); }
  const store = openHistoryStore(f.local.historyFile), before = f.historyBytes(), binding = f.binding();
  const now = Math.max(Date.now(), f.state().head.canonicalTime);
  let reads = 0, failure;
  try {
    const result = buildRelayQueue({ now: () => now, operations: [operation.intentId],
      host: { historyFile: f.local.historyFile, storage: f.config.storage, binding, algorithm: algorithmFor(f.local.domain) },
      read(query) {
        reads++;
        if (reads === 2) store.close();
        try { return store.withExclusiveWriter(() => relayLogDataOf(store.state(), query, binding)); }
        catch (error) { failure = error; throw error; }
      } });
    assert.equal(reads, 2, 'the initial query succeeded before the later actual store failure');
    assert.equal(failure.code, 'READ_UNAVAILABLE');
    assert.equal(result.health, 'HALTED'); assert.equal(result.halt.code, failure.code);
    halted(result.halt, failure);
    assert.deepEqual(result.rows, []); assert.deepEqual(result.counts, { open: 0, overdue: 0, unregistered: null, storageRecovered: 0 });
    assert.equal(result.next, null); assert.equal(result.truncated, false);
    assert.equal(result.halt.message, 'The history cannot be used: the history could not be read. Nothing was written or sent.');
    assert.ok(!result.halt.message.includes(f.directory), 'the Core closed-store path stays private');
    console.log(JSON.stringify({ case: 'later-read', reads, result }));
    assert.deepEqual(f.historyBytes(), before); assert.equal(f.countCalls(), 0);
  } finally { store.close(); }
});
