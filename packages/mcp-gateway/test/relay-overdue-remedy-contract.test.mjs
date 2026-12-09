// Review disposition 20261111T052403Z: overdue not-held PENDING advertises
// cancel,hold,reschedule before the existing negative remedy filters.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { relayCommandRowId } from '@ramex-labs/irontrellis';
import { relayCodeMessage } from '@ramex-labs/irontrellis/adapter';
import { openRelayProducer } from '../../core/test/support/relay-fixture.mjs';
import { relayStorageFixture, retainRelayOperation } from './support/relay-storage-fixture.mjs';

const OPS = fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url));
const names = row => row.remedies.map(remedy => remedy.name);
const overdueNextStep = 'Cancel it, hold it, or reschedule to give it more time. Holding does not extend the deadline.';

test('AT076 reviewed overdue remedy: advertised hold records; fresh unlisted commands refuse; recorded id wins first', { timeout: 30000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'reviewed-overdue-remedy' }), operator = await f.installOperator();
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'reviewed-remedy' });
  let now = Math.max(Date.now(), f.state().head.canonicalTime), childNumber = 0;
  f.local.now = () => now;
  const label = 'reviewed-overdue-remedy', operation = retainRelayOperation(f, label), config = f.config;
  const ticket = config.operations.find(job => job.name === 'create_incident_ticket');
  writeFileSync(f.configFile, JSON.stringify({ ...config, operations: [{ ...ticket, name: 'overdue_remedy', businessKey: `relay-fixture:${label}` }] }) + '\n', { mode: 0o600 });
  const producer = await openRelayProducer({ ...f, storageBinding: f.binding(), relayDispatchNotStarted: f.hostDispatchNotStarted });
  try { await producer.seedPending(operation, { expiresAt: now + 1 }); }
  finally { await producer.close(); }
  now = Math.max(Date.now(), f.state().relays.get(operation.intentId).expiresAt + 1);
  // Relay-off opening is intentional: queue reads must not sweep this real overdue chain.
  const gateway = await f.open();
  const commands = [], views = [], evidence = process.env.RELAY_OVERDUE_REMEDY_EVIDENCE;
  if (evidence) mkdirSync(evidence, { recursive: true });
  function cli(argv, expected) {
    const n = ++childNumber, preload = join(f.directory, `reviewed-clock-${n}.mjs`), signLog = join(f.directory, `reviewed-sign-${n}.json`);
    writeFileSync(preload, `Date.now=()=>${now};\nimport crypto from 'node:crypto';\nimport {writeFileSync} from 'node:fs';\nimport {syncBuiltinESMExports} from 'node:module';\nlet signs=0;const original=crypto.sign;crypto.sign=(...args)=>{signs++;return original(...args)};syncBuiltinESMExports();\nprocess.on('exit',()=>writeFileSync(${JSON.stringify(signLog)},JSON.stringify({signs})));\n`, { mode: 0o600 });
    const child = spawnSync(process.execPath, ['--import', pathToFileURL(preload).href, OPS, ...argv], { encoding: 'utf8', timeout: 15000 });
    const receipt = { argv, status: child.status, signal: child.signal, stdout: child.stdout, stderr: child.stderr,
      signs: existsSync(signLog) ? JSON.parse(readFileSync(signLog, 'utf8')).signs : null };
    commands.push(receipt);
    if (evidence) writeFileSync(join(evidence, 'commands-progress.json'), JSON.stringify(commands, null, 2) + '\n');
    assert.equal(child.error, undefined, String(child.error)); assert.equal(child.signal, null, child.stderr);
    assert.equal(child.status, expected, child.stdout + child.stderr); assert.equal(child.stderr, '');
    return { answer: JSON.parse(child.stdout), signs: receipt.signs };
  }
  const argv = (name, commandId) => [`relay-${name}`, '--config', f.configFile, '--operation', operation.intentId, '--command-id', commandId,
    '--operator-session', operator.session, '--operator-key', operator.keyFile,
    ...(name === 'reschedule' ? ['--expires-at', new Date(now + 3600000).toISOString()] : ['--reason', 'reviewed-remedy'])];
  function rows(expectedNames, note = null) {
    const live = gateway.relayQueue().rows.find(row => row.intentId === operation.intentId);
    const metadata = cli(['relay-queue', '--config', f.configFile], 0).answer.rows.find(row => row.intentId === operation.intentId);
    for (const row of [live, metadata]) {
      assert.ok(row); assert.deepEqual(names(row), expectedNames); assert.equal(row.remedyNote, note);
      if (row.reasonCode === 'DEADLINE_PASSED') assert.equal(row.nextStep, overdueNextStep);
    }
    views.push({ live, metadata }); return live;
  }
  function refused(name, commandId, reason) {
    const before = f.historyBytes(), result = cli(argv(name, commandId), 2);
    assert.equal(result.answer.status, 'REFUSED'); assert.equal(result.answer.written, false);
    assert.equal(result.answer.reason, reason); assert.equal(result.signs, 0); assert.deepEqual(f.historyBytes(), before);
    return result.answer;
  }
  const initial = rows(['cancel', 'hold', 'reschedule']);
  assert.equal(initial.status, 'PENDING'); assert.equal(initial.held, false); assert.equal(initial.reasonCode, 'DEADLINE_PASSED');
  for (const use of ['call', 'queue']) assert.equal(relayCodeMessage(use, 'DEADLINE_PASSED').nextStep, overdueNextStep);
  const originalHistory = f.historyBytes();
  // The sole genuinely unlisted state command has a fresh identity and refuses.
  refused('release', 'fresh:unlisted-release', 'RELAY_HOLD_STATE');
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: null, reason: 'negative-remedy-filter' });
  now = Math.max(now, f.state().head.canonicalTime);
  rows([], 'RELAY_OPERATOR_SIGNER_REQUIRED');
  for (const name of ['cancel', 'hold', 'release', 'reschedule']) refused(name, `fresh:filtered-${name}`, 'RELAY_OPERATOR_SIGNER_REQUIRED');
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'restore-remedy-filter' });
  now = Math.max(now, f.state().head.canonicalTime);
  const restored = rows(['cancel', 'hold', 'reschedule']), commandId = 'advertised:overdue-hold';
  const values = { '<gateway.json>': f.configFile, '<new-id>': commandId, '<identifier>': 'reviewed-remedy', '<session>': operator.session, '<file>': operator.keyFile };
  const advertised = restored.remedies.find(remedy => remedy.name === 'hold').command.split(' ').slice(1).map(value => values[value] ?? value);
  assert.ok(advertised.every(value => !value.includes('<')));
  const held = cli(advertised, 0).answer;
  assert.equal(held.status, 'RECORDED'); assert.equal(held.written, true);
  assert.equal(held.eventId, relayCommandRowId(operation.intentId, commandId));
  assert.equal(f.state().relays.get(operation.intentId).held, true);
  rows(['release', 'cancel', 'reschedule']);
  refused('hold', 'fresh:unlisted-held-hold', 'RELAY_HOLD_STATE');
  // Prior-command identity wins before the now-refused fresh HELD transition.
  let before = f.historyBytes(), repeated = cli(advertised, 0);
  assert.equal(repeated.answer.status, 'ALREADY_RECORDED'); assert.equal(repeated.answer.written, false);
  assert.equal(repeated.answer.eventId, held.eventId); assert.equal(repeated.signs, 0); assert.deepEqual(f.historyBytes(), before);
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: null, reason: 'repeat-before-policy' });
  now = Math.max(now, f.state().head.canonicalTime); rows([], 'RELAY_OPERATOR_SIGNER_REQUIRED');
  before = f.historyBytes(); repeated = cli(advertised, 0);
  assert.equal(repeated.answer.status, 'ALREADY_RECORDED'); assert.equal(repeated.answer.eventId, held.eventId);
  assert.equal(repeated.answer.written, false); assert.equal(repeated.signs, 0); assert.deepEqual(f.historyBytes(), before);
  assert.equal(f.countCalls(), 0);
  if (evidence) { writeFileSync(join(evidence, 'before.jsonl'), originalHistory); writeFileSync(join(evidence, 'after.jsonl'), f.historyBytes()); writeFileSync(join(evidence, 'actual-caller-receipts.json'), JSON.stringify({ views, commands }, null, 2) + '\n'); }
  t.diagnostic(JSON.stringify({ initialRemedies: names(initial), freshUnlisted: 'REFUSED', advertisedHold: held.eventId, repeat: repeated.answer.status,
    operatorFilter: 'RELAY_OPERATOR_SIGNER_REQUIRED', U: f.countCalls() }));
  await gateway.close();
});
