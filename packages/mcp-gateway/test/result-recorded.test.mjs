// The history already says what came of a call: the reply, an effect or an outcome. Then reconcile-fenced gives no permit and closes nothing,
// with either option: no run would send the job again, and a closure would sign that it was not sent.
import '../../../scripts/test-runner-only.mjs'; import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs, { mkdirSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { lifecycleAuthorizationHash, openHistoryStore, openLocalRuntime } from '@ramex-labs/irontrellis';
import { readGatewayConfig, storageBindingOf } from '../dist/config.js';
import { ownerStepsOf, RESULT_RECORDED_NOTICE } from '../dist/maybe-sent.js';
import { reconcileFencedAdmission } from '../dist/operations.js';
import { openRecordLookup } from '../dist/record-lookup.js';
import { createAmbiguousStop, ensureBoundStopping } from '../dist/stopping-files.js';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';
/** A second copy of the gateway module stands for a newly started process: it doesn't know what this one sent. */
const { createGateway: inAnotherProcess } = await import('../dist/gateway.js?another-process');

const cli = fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url)), JOB = 'create_incident_ticket';
const PERMIT = { allowPossibleSecondSend: true }, CLOSE = { providerShowsNoCall: true }, OPTIONS = { 'no option': {}, '--allow-possible-second-send': PERMIT, '--provider-shows-no-call': CLOSE };
const command = (f, options, line) => reconcileFencedAdmission({ configFile: f.configFile, operationId: f.operationId, ...options }, line);
const permitFiles = f => readdirSync(f.config.storage).filter(name => /\.recovery-(permit|used)\.json$/.test(name));

/** An outcome, signed by the job's own session for the history as it is now, and ready to append. The format allows it; no IronTrellis program writes one of these. */
async function outcome(f, status) {
  const state = f.state(), session = f.config.session, admission = state.intentAdmissions.get(f.operationId), { agentId, credentialKeyId, controlEpoch } = state.runtimeSessions.get(session), position = admission.admissionEventPosition;
  const evidenceReference = { kind: 'EVENT', eventId: admission.admissionEventId, eventType: 'TRANSACTION_INTENT_ADMITTED', position, historyHash: state.eventHistoryHashes[position] };
  const event = { id: 'outcome:' + status, type: 'TRANSACTION_OUTCOME_RECORDED', timestamp: state.head.canonicalTime, data: { intentId: f.operationId, status, attesterId: agentId, evidenceReference } };
  const binding = { runtimeSessionId: session, credentialKeyId, controlEpoch }, hash = lifecycleAuthorizationHash(state.genesis.domain, event, state.head, binding), signature = await f.local.signHash(hash);
  return () => { const store = openHistoryStore(f.local.historyFile); try { store.appendAtExpectedHead({ ...event, data: { ...event.data, recordAuthorization: { ...binding, hash, signature } } }, state.head); } finally { store.close(); } };
}
const recordOutcome = async (f, status) => (await outcome(f, status))();
/** What the history records, and how many calls went out for it. */
const RESULTS = {
  'the reply': { calls: 1, async record(f) {
    f.persist(); const g = await f.open(); assert.equal((await g.run(JOB, relayTitle)).status, 'RESPONSE_RETAINED'); await g.close(); const { attempt, report } = f.paths();
    for (const path of [attempt, report, join(f.config.storage, 'barriers')]) rmSync(path, { recursive: true }); // every file of the sending is lost
    assert.ok(f.state().intentConsumptions.has(f.operationId)); } },
  'an effect': { calls: 0, record: f => openLocalRuntime(f.local).recordEffect({ effectId: 'effect:1', intentId: f.operationId, measurer: { kind: 'SESSION', id: f.state().runtimeSessions.get(f.config.session).agentId },
    metric: 'amount', unit: 'cent', amount: 1n, observedAt: f.state().head.canonicalTime }) },
  'a final outcome (CONFIRMED)': { calls: 0, record: f => recordOutcome(f, 'CONFIRMED') },
  'an outcome that is not final (OUTCOME_UNKNOWN)': { calls: 0, record: f => recordOutcome(f, 'OUTCOME_UNKNOWN') },
  'an outcome that is not final (DISPUTED)': { calls: 0, record: f => recordOutcome(f, 'DISPUTED') },
};
const fence = f => f.owner.advanceEpoch({ agent: 'worker', from: 1, to: 2 });
const ACCESS = { 'the access is current': async () => {}, 'the access is revoked': f => f.owner.revoke('write'), 'the session is fenced': fence };
/** A local stop of this job: one the gateway leaves when it can't tell, or one with the lapse that it saw. */
function stop(f, bound) {
  const config = readGatewayConfig(f.configFile), store = openHistoryStore(f.local.historyFile, { inspect: true, witness: false, validateLikeWriter: true }); let records;
  try { store.withExclusiveWriter(() => {
    const state = store.state(), { admissionEventId, admissionHead } = state.intentAdmissions.get(f.operationId), job = { operationId: f.operationId, historyId: state.eventHistoryHashes[0], admissionEventId, admissionHead };
    records = openRecordLookup({ storage: config.storage, historyId: job.historyId, slot: storageBindingOf(config).slot, lease: false, allowance: () => state.intentAdmissions.size, state: () => state });
    const present = id => records.attemptPresent(id);
    if (bound) ensureBoundStopping(config.storage, { version: 'irontrellis-mcp-stopping/2', ...job, lapses: [{ cause: 'FENCED' }] }, present);
    else createAmbiguousStop(config.storage, { version: 'irontrellis-mcp-ambiguous/1', ...job, reason: 'ACCOUNTING_OR_AUTHORITY_UNAVAILABLE' }, present);
  }); } finally { records?.release(); store.close(); }
}
async function admitted(t, label) {
  const f = await relayStorageFixture(t, { label }), first = await f.open(); assert.equal((await first.run(JOB, relayTitle)).reason, 'DELAYED'); await first.close(); return f;
}
const notClosed = f => { assert.ok(f.state().intentOutcomeStates.has(f.operationId)); assert.equal(f.state().admissionLapses.has(f.operationId), false); assert.deepEqual(readdirSync(f.config.storage).filter(name => name.endsWith('.stopping.json')), [], 'no stop is left'); };
/** Refused, and nothing is written: no event, no file, no line for a permit or a closure. */
async function refuses(f, options, what) {
  const before = f.historyBytes(), files = readdirSync(f.config.storage).sort(), lines = [];
  await assert.rejects(command(f, options, (_history, act) => lines.push(act)), error => {
    assert.deepEqual([error.code, error.detail, ownerStepsOf(error)], ['DISPATCH_STARTED', RESULT_RECORDED_NOTICE, undefined], what); return true; }, what);
  assert.deepEqual(f.historyBytes(), before, what); assert.deepEqual(readdirSync(f.config.storage).sort(), files, what); assert.deepEqual(lines, [], what);
}

for (const [result, { calls, record }] of Object.entries(RESULTS)) for (const [access, change] of Object.entries(ACCESS))
  test(`RR1 the history records ${result}, no file of a sending is there, and ${access}: no permit and no closure, with either option`, { timeout: 60_000 }, async t => {
    const f = await admitted(t, 'rr1'); await command(f, PERMIT); const [name] = permitFiles(f), unused = join(f.config.storage, name), aside = join(f.directory, 'unused'), kept = join(f.directory, 'kept.key'), key = f.config.keyFile;
    renameSync(unused, aside); await record(f); await change(f); assert.deepEqual(permitFiles(f), []);
    const beside = { nothing: () => {}, 'an unused permit': () => renameSync(aside, unused), 'a stop': () => { rmSync(unused); stop(f, false); }, 'a stop with its lapse': () => { rmSync(join(f.config.storage, readdirSync(f.config.storage).find(one => one.endsWith('.stopping.json')))); stop(f, true); } };
    for (const [there, put] of Object.entries(beside)) { put(); for (const [option, options] of Object.entries(OPTIONS)) for (const keyThere of [true, false]) {
      if (!keyThere) renameSync(key, kept); try { await refuses(f, options, [there, option, keyThere ? 'key file there' : 'no key file'].join(', ')); } finally { if (!keyThere) renameSync(kept, key); }
    } }
    assert.equal(f.state().admissionLapses.has(f.operationId), false); assert.equal(f.countCalls(), calls);
  });

for (const [result, { calls, record }] of Object.entries(RESULTS)) test(`RR2 the history records ${result}: also with an unused permit that fits, no run sends the job, so nobody needs the refused permit`, { timeout: 60_000 }, async t => {
  const f = await admitted(t, 'rr2'); if (calls === 0) f.persist(); await command(f, PERMIT); const path = join(f.config.storage, permitFiles(f)[0]), given = JSON.parse(readFileSync(path, 'utf8')); rmSync(path);
  await record(f); const operator = await f.installOperator(); await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'rr2' });
  for (const overrides of [{ anchoring: undefined }, {}, { relay: {} }]) {
    writeFileSync(path, JSON.stringify({ ...given, approvedHead: f.state().head, expiresAt: Date.now() + 600_000 }), { mode: 0o600 });
    const g = await f.open(overrides, inAnotherProcess), answer = await g.run(JOB, relayTitle), shown = g.status(JOB); await g.close(); t.diagnostic(JSON.stringify([answer.status, answer.reason, shown.status, shown.reason]));
    assert.equal(f.countCalls(), calls, JSON.stringify(answer)); assert.notEqual(answer.dispatchPerformed, true); assert.deepEqual([shown.status, shown.reason], ['RECONCILIATION_ONLY', 'RECORDED_EVIDENCE'], JSON.stringify(shown));
  }
});

// Another process can record an outcome after the command's first look: the session's key signs the closure right after the operator's line is
// written; without that key the owner's key does, once the command holds the host.
test('RR3 an outcome that is not final is recorded while the command closes the job on the owner\'s word, with the session\'s key: nothing is closed', { timeout: 60_000 }, async t => {
  const f = await admitted(t, 'rr3'); await command(f, PERMIT); await f.owner.revoke('write'); const late = await outcome(f, 'OUTCOME_UNKNOWN'); let lines = 0;
  await assert.rejects(command(f, CLOSE, () => { lines++; late(); }), error => error.code === 'KEY_UNAVAILABLE'); assert.equal(lines, 1, 'SETUP: the outcome came in between'); notClosed(f);
});
test('RR3 the same with the owner\'s key', { timeout: 60_000 }, async t => {
  const f = await admitted(t, 'rr3'); await f.owner.revoke('write'); rmSync(f.config.keyFile); const late = await outcome(f, 'OUTCOME_UNKNOWN'), open = fs.openSync; let met = 0;
  fs.openSync = (path, ...rest) => { if (String(path).includes('gateway-host.lock') && met++ === 0) late(); return open(path, ...rest); }; syncBuiltinESMExports();
  try { await assert.rejects(command(f, CLOSE), error => error.code === 'DISPATCH_STARTED' && error.detail === RESULT_RECORDED_NOTICE); } finally { fs.openSync = open; syncBuiltinESMExports(); }
  assert.ok(met > 0, 'SETUP: the outcome came in between'); notClosed(f);
});

test('RR4 the command says what is so and where to look, in the words of its refusal, and ends with 2', { timeout: 60_000 }, async t => {
  const f = await admitted(t, 'rr4'), home = join(f.directory, 'home'); await RESULTS['the reply'].record(f); mkdirSync(home, { mode: 0o700 });
  for (const args of [[], ['--allow-possible-second-send'], ['--provider-shows-no-call']]) {
    const done = spawnSync(process.execPath, [cli, 'reconcile-fenced', '--config', f.configFile, '--operation', f.operationId, ...args], { encoding: 'utf8', env: { ...process.env, HOME: home, IRONTRELLIS_HOME: home } });
    assert.equal(done.status, 2, done.stdout + done.stderr); assert.equal(done.stdout, ''); assert.equal(done.stderr, JSON.stringify({ status: 'REFUSED', reason: 'DISPATCH_STARTED',
      detail: RESULT_RECORDED_NOTICE.replace('Nothing was changed.', 'Some files may have been written; check the admission in the history and its local stop or recovery permit.'), // the command's general sentence
      nextStep: 'Do not send the work again. For an exactly-once job, check irontrellis_status with inspection permission. Resolve any uncertainty with the provider.' }) + '\n');
  }
});
