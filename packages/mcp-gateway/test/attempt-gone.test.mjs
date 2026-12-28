// With live anchoring: a barrier record is there, the attempt file is not. The attempt may have been lost after the call was sent, so
// nothing is sent until the owner gives a permit, and no answer says "not started". The everyday way, a run that had to wait for its
// anchor report, leaves no barrier record and needs no owner.
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import fs from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import { basename, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { IronTrellisError, openHistoryStore } from '@ramex-labs/irontrellis';
import { openRelayOperator } from '@ramex-labs/irontrellis/adapter';
import { readGatewayConfig, storageBindingOf } from '../dist/config.js';
import { GatewayError } from '../dist/data.js';
import { appendBarrier, liveAttempt, readBarrierChain } from '../dist/dispatch-files.js';
import { reconcileFencedAdmission, relayCancel, relayQueue } from '../dist/operations.js';
import { NO_LINE_NO_CLOSURE, NO_LINE_NO_PERMIT, ownerSteps, wayOutWithoutLine } from '../dist/maybe-sent.js';
import { openRecordLookup } from '../dist/record-lookup.js';
import { createAmbiguousStop, stoppingPath } from '../dist/stopping-files.js';
import { setH2AwaitHook } from '../../core/test/support/seams-live.mjs';
import { startFakeWitness } from '../../core/test/helpers/fake-witness.mjs';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';
/** A second copy of the gateway module stands for another process: what it sent, the gateways of this process know only from the files and the history. */
const { createGateway: inAnotherProcess } = await import('../dist/gateway.js?another-process'), { createGateway } = await import('../dist/gateway.js');

const run = gateway => gateway.run('create_incident_ticket', relayTitle);
const context = f => { const a = f.state().intentAdmissions.get(f.operationId); return { operationId: f.operationId, admissionHead: a.admissionHead }; };
const barriers = f => readBarrierChain(f.config.storage, context(f)).length;

/** Admitted, waited, report there; then the state a crash between the barrier and the attempt leaves: one barrier, no attempt. */
async function barrierOnly(t, label, { relay = false } = {}) {
  const f = await relayStorageFixture(t, { label }), overrides = relay ? { relay: { expiresAfterMs: 60_000 } } : {}; let operator;
  if (relay) { operator = await f.installOperator(); await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: label }); }
  const first = await f.open(overrides), waited = await run(first);
  assert.equal(waited.reason, 'DELAYED', JSON.stringify(waited)); await first.close();
  const { claimedReport: r, reportDigest } = f.persist(), store = openHistoryStore(f.local.historyFile);
  try { store.withExclusiveWriter(() => appendBarrier(f.config.storage, { ...context(f), resumed: false }, { statementDigest: r.statement.digest, statementHead: r.statement.head,
    profileId: r.profileId, chainId: r.chainId, label: r.finality.label, mode: r.finality.mode, reportDigest }, undefined, liveAttempt(f.config.storage))); }
  finally { store.close(); }
  return { f, overrides, operator };
}
/** What an owner or agent reads when the wait for an anchor report ended. None of it says that the call was not sent, and no new operation is offered before the look at the service. */
const ENDED = { EXPIRED: 'The anchor did not arrive in time. The call will not be sent from here. ', CANCELLED: 'An operator cancelled this call. It will not be sent from here. ' };
const NO_RECORD = 'This machine has no record that it was sent.', MAYBE_SENT = 'It may already have been sent.';
const LOOK_FIRST = 'Check with the service the call goes to. If the work was not done and is still wanted, start it as a new operation.';
const endOf = (how, before) => [ENDED[how] + before, LOOK_FIRST];
const queued = async (f, location = { configFile: f.configFile }) => { const { rows } = await relayQueue(location, { operation: f.operationId }); assert.equal(rows.length, 1); return [rows[0].reason, rows[0].nextStep]; };
const command = (f, options = {}) => reconcileFencedAdmission({ configFile: f.configFile, operationId: f.operationId, ...options });
/** The owner looked at the provider and permits one more send. */
async function permit(f, expected = 'RECOVERY_PERMIT_ISSUED') { assert.equal((await command(f, { allowPossibleSecondSend: true })).status, expected); }
/** An ambiguous stop, as the gateway leaves it when accounting or authority could not be read. */
function ambiguousStop(f) {
  const config = readGatewayConfig(f.configFile), reader = openHistoryStore(f.local.historyFile, { inspect: true, witness: false, validateLikeWriter: true }); let records;
  try { reader.withExclusiveWriter(() => {
    const state = reader.state(), admission = state.intentAdmissions.get(f.operationId);
    records = openRecordLookup({ storage: config.storage, historyId: state.eventHistoryHashes[0], slot: storageBindingOf(config).slot, lease: false, allowance: () => state.intentAdmissions.size, state: () => state });
    createAmbiguousStop(config.storage, { version: 'irontrellis-mcp-ambiguous/1', operationId: f.operationId, historyId: state.eventHistoryHashes[0], admissionEventId: admission.admissionEventId,
      admissionHead: admission.admissionHead, reason: 'ACCOUNTING_OR_AUTHORITY_UNAVAILABLE' }, id => records.attemptPresent(id));
  }); } finally { records?.release(); reader.close(); }
}
/** The command refuses, says why, and leaves the history and the folder as they were. */
async function asksFirst(f, options) {
  const before = f.historyBytes(), files = readdirSync(f.config.storage).sort();
  await assert.rejects(command(f, options), error => error.code === 'OUTCOME_UNKNOWN' && /may already have been sent, or still be on its way\. First make sure that no gateway still waits for its answer;/.test(error.detail));
  assert.deepEqual(f.historyBytes(), before); assert.deepEqual(readdirSync(f.config.storage).sort(), files);
}
const permits = f => readdirSync(f.config.storage).filter(name => name.endsWith('.recovery-permit.json')).length;
/** With live anchoring the barrier record shows that the call may have been sent; without it a job of an earlier run is sent only with the permit. Both: outcome unknown. */
function needsPermit(f, answer) {
  assert.equal(answer.status, 'OUTCOME_UNKNOWN', JSON.stringify(answer)); assert.equal(answer.dispatchPerformed, undefined);
  assert.equal(answer.reason, 'RECOVERY_PERMIT_REQUIRED', JSON.stringify(answer));
  assert.equal(answer.mayHaveCommitted, true); assert.equal(answer.externalOutcome, 'NOT_PROVEN');
  assert.match(answer.notice, /reconcile-fenced/); assert.doesNotMatch(JSON.stringify(answer), /NOT_STARTED|nothing was (sent|dispatched)|allow-possible-second-send/i);
}

for (const relay of [false, true]) {
  const how = relay ? 'with a relay' : 'without a relay';
  test(`AG1 ${how}: a run that waited for its report leaves no barrier; the next run sends without the owner`, { timeout: 60_000 }, async t => {
    const f = await relayStorageFixture(t, { label: 'ag1' }), overrides = relay ? { relay: { expiresAfterMs: 60_000 } } : {};
    if (relay) { const operator = await f.installOperator(); await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'ag1' }); }
    const g = await f.open(overrides), waited = await run(g); assert.equal(waited.reason, 'DELAYED');
    assert.equal(Object.hasOwn(waited, 'mayHaveCommitted'), false, 'nothing was ever sent, and the answer raises no doubt'); assert.equal(barriers(f), 0);
    f.persist(); const sent = await run(g);
    assert.equal(sent.status, 'RESPONSE_RETAINED', JSON.stringify(sent)); assert.equal(f.countCalls(), 1); assert.equal(barriers(f), 1);
  });

  test(`AG2 ${how}: a barrier and no attempt: nothing is sent, run and status say that a permit is needed, no barrier is added`, { timeout: 60_000 }, async t => {
    const { f, overrides } = await barrierOnly(t, 'ag2', { relay }), g = await f.open(overrides);
    needsPermit(f, g.status('create_incident_ticket'));
    for (let i = 0; i < 2; i++) needsPermit(f, await run(g));
    needsPermit(f, g.status('create_incident_ticket'));
    assert.equal(f.countCalls(), 0); assert.equal(existsSync(f.paths().attempt), false); assert.equal(barriers(f), 1);
  });

  test(`AG3 ${how}: with the owner's permit the job is sent exactly once and the permit is used up`, { timeout: 60_000 }, async t => {
    const { f, overrides } = await barrierOnly(t, 'ag3', { relay }); await permit(f); assert.equal(permits(f), 1);
    const g = await f.open(overrides), before = g.status('create_incident_ticket');
    assert.equal(before.mayHaveCommitted, true); assert.doesNotMatch(JSON.stringify(before), /NOT_STARTED/);
    if (relay) { // this run writes the relay's own entry, so the history moves and the permit no longer fits: the owner is asked again
      const moved = await run(g); assert.equal(moved.reason, 'RECOVERY_PERMIT_INVALID', JSON.stringify(moved)); assert.equal(moved.mayHaveCommitted, true);
      assert.equal(f.countCalls(), 0); assert.equal(barriers(f), 1); await asksFirst(f); await permit(f, 'RECOVERY_PERMIT_RENEWED');
    }
    const sent = await run(g);
    assert.equal(sent.status, 'RESPONSE_RETAINED', JSON.stringify(sent)); assert.equal(f.countCalls(), 1); assert.equal(barriers(f), 2); assert.equal(permits(f), 0);
    assert.equal((await run(g)).status, 'RECONCILIATION_ONLY'); assert.equal(f.countCalls(), 1);
  });
}

test('AG4 a stop that appears after the wait, before the call is sent: no barrier is written, so no permit is needed for it', { timeout: 60_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'ag4' }), g = await f.open();
  assert.equal((await run(g)).reason, 'DELAYED'); f.persist();
  let planted = false;
  setH2AwaitHook(name => { if (!planted && name === 'execution/localExecutionWithHooks/run/coordinator.invoke:1') { planted = true;
    const state = f.state(), a = state.intentAdmissions.get(f.operationId), store = openHistoryStore(f.local.historyFile);
    try { store.withExclusiveWriter(() => createAmbiguousStop(f.config.storage, { version: 'irontrellis-mcp-ambiguous/1', operationId: f.operationId, historyId: state.eventHistoryHashes[0],
      admissionEventId: a.admissionEventId, admissionHead: a.admissionHead, reason: 'ACCOUNTING_OR_AUTHORITY_UNAVAILABLE' }, liveAttempt(f.config.storage))); } finally { store.close(); } } });
  t.after(() => setH2AwaitHook(undefined));
  const stopped = await run(g); setH2AwaitHook(undefined);
  assert.equal(planted, true); assert.equal(existsSync(stoppingPath(f.config.storage, f.operationId)), true);
  assert.equal(stopped.status, 'STOPPED', JSON.stringify(stopped)); assert.equal(f.countCalls(), 0); assert.equal(barriers(f), 0);
});

test('AG5 the history moved after the permit was given: nothing is sent, and the answer says that the permit no longer fits', { timeout: 60_000 }, async t => {
  const { f } = await barrierOnly(t, 'ag5'); await permit(f);
  await f.owner.createRole({ id: 'moves-the-head' }); f.persist({ ...f.report(), observedAt: 1 });
  const g = await f.open(), answer = await run(g);
  assert.equal(answer.reason, 'RECOVERY_PERMIT_INVALID', JSON.stringify(answer)); assert.equal(answer.mayHaveCommitted, true);
  assert.equal(f.countCalls(), 0); assert.equal(barriers(f), 1); assert.equal(existsSync(f.paths().attempt), false);
});

test('AG6 the history moves during the run, after the permit was read: nothing is sent and no barrier is added', { timeout: 60_000 }, async t => {
  const { f } = await barrierOnly(t, 'ag6'); await permit(f);
  const g = await f.open(); let moved;
  setH2AwaitHook(name => { if (moved === undefined && name === 'execution/localExecutionWithHooks/run/coordinator.invoke:1') { moved = f.owner.createRole({ id: 'moves-the-head' }); return moved; } });
  t.after(() => setH2AwaitHook(undefined));
  const answer = await run(g); setH2AwaitHook(undefined);
  assert.notEqual(moved, undefined, 'the step was reached');
  assert.equal(answer.reason, 'RECOVERY_PERMIT_INVALID', JSON.stringify(answer)); assert.equal(answer.mayHaveCommitted, true);
  assert.equal(f.countCalls(), 0); assert.equal(barriers(f), 1); assert.equal(permits(f), 1);
});

test('AG7 two runs at once with one permit: the job is sent once', { timeout: 60_000 }, async t => {
  const { f } = await barrierOnly(t, 'ag7'); await permit(f);
  const one = await f.open(), two = await f.open(), answers = await Promise.all([run(one), run(two)]);
  assert.equal(f.countCalls(), 1, JSON.stringify(answers)); assert.equal(answers.filter(a => a.status === 'RESPONSE_RETAINED').length, 1, JSON.stringify(answers));
});

/** Admitted without a sent call, and then the gateway without anchoring: the same files as after a sent call whose attempt file is gone. */
async function withoutAnchoring(t, label) {
  const f = await relayStorageFixture(t, { label }), g = await f.open();
  assert.equal((await run(g)).reason, 'DELAYED'); await g.close();
  return f;
}
const cli = fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url));
const owner = (f, ...args) => ownerOn([], f, ...args);
const ownerOn = (node, f, ...args) => spawnSync(process.execPath, [...node, cli, 'reconcile-fenced', '--config', f.configFile, '--operation', f.operationId, ...args], { encoding: 'utf8', env: { ...process.env, HOME: join(f.directory, 'home'), IRONTRELLIS_HOME: join(f.directory, 'home') } });

test('AG8 the owner reads where to look and what to run then; only the option permits a send, and the operator record names it', { timeout: 60_000 }, async t => {
  const f = await withoutAnchoring(t, 'ag8'); mkdirSync(join(f.directory, 'home'), { mode: 0o700 });
  const g = await f.open({ anchoring: undefined }); needsPermit(f, await run(g));
  const before = f.historyBytes(), asked = owner(f); assert.equal(asked.status, 2, asked.stdout + asked.stderr); assert.match(asked.stderr, /"ifTheProviderHasIt":"Do not send it again/);
  // The ordinary case, the session is still current: only these steps are shown, so they have to say that the call can still be running.
  assert.match(asked.stderr, /"ifTheProviderDoesNotHaveIt":"Only when no gateway still waits for the answer, and the provider has had time to show the call: run exactly this command\. It permits one more send, for 15 minutes\."/);
  const text = JSON.parse(asked.stderr); t.diagnostic(asked.stderr);
  assert.equal(text.operationId, f.operationId); assert.equal(typeof text.businessKey, 'string'); assert.match(text.ifTheProviderHasIt, /Do not send it again/);
  assert.ok(asked.stderr.indexOf('ifTheProviderHasIt') < asked.stderr.indexOf('ifTheProviderDoesNotHaveIt')); assert.match(text.command, / --allow-possible-second-send$/);
  assert.deepEqual(f.historyBytes(), before); assert.equal(permits(f), 0); needsPermit(f, await run(g));
  const given = owner(f, '--allow-possible-second-send');
  if (process.platform === 'win32' && given.status === 2) { // no record file of this account here yet: no permit, and the text names the way out
    assert.equal(permits(f), 0); assert.match(given.stderr, /no permit was given/); assert.match(given.stderr, /irontrellis brief.*windows approve-helper --history/); await permit(f);
  } else {
    assert.equal(given.status, 0, given.stderr); const answer = JSON.parse(given.stdout); assert.equal(answer.status, 'RECOVERY_PERMIT_ISSUED'); assert.equal(answer.operatorRecord, 'WRITTEN', given.stdout);
  }
  if (process.platform !== 'win32') { // on Windows the store is one for the computer
    const line = readdirSync(join(f.directory, 'home'), { recursive: true }).filter(p => p.endsWith('.jsonl')).flatMap(p => readFileSync(join(f.directory, 'home', p), 'utf8').trim().split('\n')).map(l => JSON.parse(l)).find(l => l.kind === 'owner-statement');
    assert.equal(line.body.option, '--allow-possible-second-send'); assert.equal(line.body.operationId, f.operationId); assert.ok(Date.parse(line.at) > 0);
  }
  assert.equal((await run(g)).status, 'RESPONSE_RETAINED'); assert.equal(f.countCalls(), 1);
  const again = owner(f, '--allow-possible-second-send'), both = owner(f, '--allow-possible-second-send', '--provider-shows-no-call');
  assert.equal(again.status, 2, 'after a send the option permits nothing'); assert.match(again.stderr, /"reason":"DISPATCH_STARTED"/); assert.equal(permits(f), 0);
  assert.equal(both.status, 2); assert.match(both.stderr, /"reason":"USAGE"/);
});

test('AG9 an ambiguous stop does not lead to a permit without the option', { timeout: 60_000 }, async t => {
  const f = await withoutAnchoring(t, 'ag9'); ambiguousStop(f); await asksFirst(f); assert.equal(permits(f), 0);
  await asksFirst(f, { providerShowsNoCall: true }); await permit(f, 'AMBIGUOUS_STOP_CLEARED');
});

test('AG10 the missing file alone never signs "not dispatched": the owner is asked first, and closes on their own word', { timeout: 60_000 }, async t => {
  const f = await withoutAnchoring(t, 'ag10'); await f.owner.revoke('write'); rmSync(f.config.keyFile);
  await asksFirst(f); await asksFirst(f, { allowPossibleSecondSend: true });
  assert.equal(f.state().admissionLapses.has(f.operationId), false);
  assert.equal((await command(f, { providerShowsNoCall: true })).status, 'NOT_DISPATCHED_AUTHORITY_LAPSED');
});

test('AG11 a relay entry that never became ANCHORED is no proof: the owner is asked first, also about a job that only waited', { timeout: 60_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'ag11' }), operator = await f.installOperator();
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'ag11' });
  const g = await f.open({ relay: { expiresAfterMs: 60_000 } }); assert.equal((await run(g)).reason, 'DELAYED'); await g.close();
  await f.owner.revoke('write'); rmSync(f.config.keyFile);
  await asksFirst(f); assert.equal(f.state().admissionLapses.has(f.operationId), false);
  assert.equal((await command(f, { providerShowsNoCall: true })).status, 'NOT_DISPATCHED_AUTHORITY_LAPSED');
});

test('AG12 the gateway signs no "not dispatched" either when the access is withdrawn and the job may have been sent', { timeout: 60_000 }, async t => {
  const f = await withoutAnchoring(t, 'ag12'); await f.owner.revoke('write');
  const g = await f.open({ anchoring: undefined }), answer = await run(g);
  assert.equal(f.state().admissionLapses.has(f.operationId), false, JSON.stringify(answer)); assert.equal(existsSync(stoppingPath(f.config.storage, f.operationId)), false);
  assert.notEqual(answer.status, 'NOT_DISPATCHED_AUTHORITY_LAPSED'); assert.equal(answer.externalOutcome, 'NOT_PROVEN', JSON.stringify(answer)); assert.equal(f.countCalls(), 0);
  t.diagnostic(JSON.stringify(answer));
});

test('AG13 with live anchoring and no barrier record: the missing record is no proof either, so nothing is signed; the owner closes on their word', { timeout: 60_000 }, async t => {
  const f = await withoutAnchoring(t, 'ag13'); await f.owner.revoke('write');
  const g = await f.open(), answer = await run(g); t.diagnostic(JSON.stringify(answer));
  assert.equal(f.state().admissionLapses.has(f.operationId), false, JSON.stringify(answer)); assert.equal(existsSync(stoppingPath(f.config.storage, f.operationId)), false);
  assert.equal(f.countCalls(), 0); assert.equal(answer.externalOutcome, 'NOT_PROVEN'); await g.close();
  rmSync(f.config.keyFile); await asksFirst(f);
  const closed = await command(f, { providerShowsNoCall: true });
  assert.equal(closed.status, 'NOT_DISPATCHED_AUTHORITY_LAPSED'); assert.match(closed.notice, /your statement/);
});

/** The host's own check refuses the call before it begins. */
const NOT_CURRENT = { assertCurrent() { throw new GatewayError('ACCESS_NOT_CURRENT'); } };
/** No answer that says or implies that this job's call was never sent. */
function neverNotSent(answer) {
  assert.doesNotMatch(answer.status, /NOT_DISPATCHED|NOT_STARTED|NOT_ADMITTED/, JSON.stringify(answer)); assert.notEqual(answer.dispatchPerformed, false, JSON.stringify(answer));
  assert.doesNotMatch(JSON.stringify(answer), /nothing was (sent|dispatched)/i); assert.ok(answer.mayHaveCommitted === true || answer.externalOutcome === 'NOT_PROVEN', JSON.stringify(answer));
}
for (const relay of [false, true]) for (const [later, change, input] of [
  ['the same call again', async () => {}, relayTitle],
  ['other arguments', async () => {}, { title: 'Another title' }],
  ['the access withdrawn', async f => { await f.owner.revoke('write'); }, relayTitle],
]) test(`AG15 ${relay ? 'with a relay' : 'without a relay'}, sent once, then the files of the attempt are lost; ${later}: run and status never say that it was not sent`, { timeout: 60_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'ag15' }), overrides = relay ? { relay: { expiresAfterMs: 60_000 } } : {};
  if (relay) { const operator = await f.installOperator(); await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'ag15' }); }
  const first = await f.open(overrides, inAnotherProcess); assert.equal((await run(first)).reason, 'DELAYED'); f.persist();
  assert.equal((await run(first)).status, 'RESPONSE_RETAINED'); assert.equal(f.countCalls(), 1); await first.close();
  for (const path of [f.paths().attempt, f.paths().report]) renameSync(path, path + '.away');
  await change(f);
  const g = await f.open(overrides), before = g.status('create_incident_ticket'), answer = await g.run('create_incident_ticket', input), after = g.status('create_incident_ticket');
  t.diagnostic(JSON.stringify([before, answer, after].map(a => [a.status, a.reason])));
  for (const one of [before, answer, after]) neverNotSent(one);
  assert.equal(f.countCalls(), 1, 'it is not sent a second time');
});

/** Without live anchoring: sent once, the reply is lost, the gateway ends, the attempt file is gone. */
async function sentWithoutAnchoring(t, label, sender = inAnotherProcess) {
  const f = await relayStorageFixture(t, { label }), g = await f.open({ anchoring: undefined }, sender), { attempt, report } = f.paths();
  setH2AwaitHook(name => { if (name === 'DISPATCH_START') writeFileSync(report, 'in the way', { mode: 0o600 }); });
  try { assert.equal((await run(g)).status, 'OUTCOME_UNKNOWN'); } finally { setH2AwaitHook(undefined); }
  assert.equal(f.countCalls(), 1); await g.close(); rmSync(attempt); rmSync(report); return f;
}
const answers = async g => [g.status('create_incident_ticket'), await run(g), g.status('create_incident_ticket')];

test('AG27 without anchoring: the job was sent, and its attempt file is gone: run and status say that the outcome is unknown and that a permit is needed', { timeout: 60_000 }, async t => {
  const f = await sentWithoutAnchoring(t, 'ag27'), g = await f.open({ anchoring: undefined }), before = f.historyBytes();
  for (const one of await answers(g)) { neverNotSent(one); needsPermit(f, one); }
  assert.equal(f.countCalls(), 1); assert.deepEqual(f.historyBytes(), before, 'nothing is signed');
});

test('AG28 without anchoring, status names the permit: unused, expired, used', { timeout: 60_000 }, async t => {
  const f = await sentWithoutAnchoring(t, 'ag28'); await permit(f); const g = await f.open({ anchoring: undefined }), shown = () => g.status('create_incident_ticket');
  const file = join(f.config.storage, readdirSync(f.config.storage).find(name => name.endsWith('.recovery-permit.json'))), kept = readFileSync(file, 'utf8');
  const ready = shown(); neverNotSent(ready); assert.deepEqual([ready.status, ready.reason, ready.mayHaveCommitted], ['OUTCOME_UNKNOWN', 'DISPATCH_STATE_UNCERTAIN', true], JSON.stringify(ready));
  assert.match(ready.notice, /The next run of this job uses the permit/);
  const invalid = one => { neverNotSent(one); assert.deepEqual([one.status, one.reason, one.mayHaveCommitted, one.dispatchPerformed], ['OUTCOME_UNKNOWN', 'RECOVERY_PERMIT_INVALID', true, undefined], JSON.stringify(one)); };
  writeFileSync(file, JSON.stringify({ ...JSON.parse(kept), expiresAt: 1 }), { mode: 0o600 }); for (const one of await answers(g)) invalid(one);
  writeFileSync(file, kept, { mode: 0o600 }); renameSync(file, file.replace('.recovery-permit.json', '.recovery-used.json')); for (const one of await answers(g)) invalid(one);
  assert.equal(f.countCalls(), 1);
});

test('AG29 without anchoring: while the run that admitted the job is still under way, status keeps its answer; once that run has ended without a send the outcome is unknown', { timeout: 60_000, skip: process.platform === 'win32' || process.getuid?.() === 0 ? 'needs a folder that cannot be written to' : false }, async t => {
  const f = await relayStorageFixture(t, { label: 'ag29' }), g = await f.open({ anchoring: undefined }), during = []; let closed = false;
  // The attempt file can't be written: the job is admitted and not sent.
  setH2AwaitHook(name => {
    if (name === 'sign-admission' && !closed) { closed = true; chmodSync(f.config.storage, 0o500); return; }
    if (closed && f.state().intentAdmissions.has(f.operationId)) { chmodSync(f.config.storage, 0o700); during.push([name, g.status('create_incident_ticket')]); }
  });
  let ended; try { ended = await run(g); } finally { setH2AwaitHook(undefined); chmodSync(f.config.storage, 0o700); }
  t.diagnostic(JSON.stringify([ended.status, ended.reason, during.map(([name, s]) => [name, s.status, s.reason, s.mayHaveCommitted])]));
  assert.equal(f.countCalls(), 0); assert.equal(existsSync(f.paths().attempt), false); assert.ok(during.length > 0, 'status was asked during the run');
  for (const [, one] of during) assert.deepEqual([one.status, one.reason, one.dispatchPerformed, one.mayHaveCommitted], ['NOT_DISPATCHED', 'NOT_STARTED', false, undefined], JSON.stringify(one));
  needsPermit(f, g.status('create_incident_ticket'));
});

for (const how of ['its files are lost afterwards', 'its files are lost while the call is on its way']) test(`AG31 a job that waited and was then sent, ${how}: the access withdrawn, the same gateway goes on: nothing is signed`, { timeout: 60_000 }, async t => {
  const later = how.endsWith('afterwards'), f = await relayStorageFixture(t, { label: 'ag31' }), g = await f.open(), call = () => run(g), { attempt, report } = f.paths();
  const lose = () => { for (const path of [attempt, report, join(f.config.storage, 'barriers')]) rmSync(path, { recursive: true, force: true }); };
  assert.equal((await call()).reason, 'DELAYED'); f.persist(); if (!later) setH2AwaitHook(name => { if (name === 'DISPATCH_START') lose(); });
  let sent; try { sent = await call(); } finally { setH2AwaitHook(undefined); } assert.equal(sent.status, later ? 'RESPONSE_RETAINED' : 'OUTCOME_UNKNOWN', JSON.stringify(sent));
  assert.equal(f.countCalls(), 1); if (later) { assert.ok(existsSync(attempt) && existsSync(report)); lose(); } else assert.ok(!existsSync(attempt) && !existsSync(report));
  await f.owner.revoke('write'); const answer = await call(); neverNotSent(answer); // with no trace anywhere this process still knows it; and nothing is signed
  assert.equal(f.state().admissionLapses.has(f.operationId), false, JSON.stringify(answer)); assert.equal(f.countCalls(), 1);
});

for (const anchored of [false, true]) test(`AG32 ${anchored ? 'with live anchoring' : 'without anchoring'}, the session ends after the execution has begun: a job of an earlier run is not called "not sent"`, { timeout: 60_000 }, async t => {
  const f = anchored ? (await barrierOnly(t, 'ag32')).f : await sentWithoutAnchoring(t, 'ag32'), g = await f.open(anchored ? {} : { anchoring: undefined }), calls = f.countCalls(); let begun = false, threw = 0;
  const assertCurrent = () => { if (begun) { threw++; throw new GatewayError('ACCESS_NOT_CURRENT'); } };
  let answer; setH2AwaitHook(name => { if (name === 'gateway/await-025') begun = true; }); try { answer = await g.run('create_incident_ticket', relayTitle, { assertCurrent }); } finally { setH2AwaitHook(undefined); }
  t.diagnostic(JSON.stringify(answer)); assert.ok(threw > 0, 'the call threw');
  neverNotSent(answer); assert.equal(answer.mayHaveCommitted, true, JSON.stringify(answer)); assert.equal(f.countCalls(), calls); assert.equal(f.state().admissionLapses.has(f.operationId), false);
});

for (const [how, sent] of [['without anchoring, sent by an earlier run', true], ['with live anchoring, the same, its barrier record there', true], ['with live anchoring, it only waited', false]])
  test(`AG33 a finding beside a committed record, ${how}: the answer ${sent ? 'does not say' : 'says, as before,'} that nothing was sent`, { timeout: 60_000 }, async t => {
    const f = how.startsWith('without') ? await sentWithoutAnchoring(t, 'ag33') : sent ? (await barrierOnly(t, 'ag33')).f : await withoutAnchoring(t, 'ag33');
    const g = await f.open(how.startsWith('without') ? { anchoring: undefined } : {});
    const finding = new IronTrellisError('COMMITTED_WITH_FINDING', true, 'a later step found something', { committed: true, eventId: 'event:x', position: 7, step: 'the witness delivery', finding: { code: 'UNKNOWN' } });
    let answer; setH2AwaitHook(name => { if (name === 'gateway/await-019') throw finding; }); try { answer = await run(g); } finally { setH2AwaitHook(undefined); }
    assert.equal(answer.status, 'COMMITTED_WITH_FINDING', JSON.stringify(answer)); assert.equal(answer.dispatchPerformed, sent ? undefined : false, JSON.stringify(answer));
    assert.equal(answer.externalOutcome, sent ? 'NOT_PROVEN' : undefined);
  });

test('AG34 a barrier record, the owner\'s permit, a relay, and no report yet: run and status say the same, and neither says that it was not sent', { timeout: 60_000 }, async t => {
  const { f, overrides } = await barrierOnly(t, 'ag34', { relay: true }); await permit(f);
  for (const name of readdirSync(f.anchoring.reportDirectory)) rmSync(join(f.anchoring.reportDirectory, name));
  const g = await f.open(overrides), first = await run(g), shown = g.status('create_incident_ticket');
  t.diagnostic(JSON.stringify([first, shown])); assert.equal(first.reason, 'DELAYED', JSON.stringify(first));
  for (const one of [first, shown]) { neverNotSent(one); assert.deepEqual([one.status, one.reason, one.mayHaveCommitted, one.externalOutcome], ['OUTCOME_UNKNOWN', 'DELAYED', true, 'NOT_PROVEN'], JSON.stringify(one)); }
  assert.equal(f.countCalls(), 0);
});

test('AG35 another process admits the job between this gateway\'s look and its run: that is not "admitted in this run", and nothing is signed', { timeout: 60_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'ag35' }), one = await f.open(), two = await f.open(); let other;
  let withdrawn = false;
  setH2AwaitHook(name => {
    if (name === 'gateway/await-025' && other === undefined) { other = null; return (async () => { other = await run(two); })(); }
    if (name === 'gateway/await-018' && other?.reason === 'DELAYED' && !withdrawn) { withdrawn = true; return f.owner.revoke('write'); }
  });
  let answer; try { answer = await run(one); } finally { setH2AwaitHook(undefined); }
  t.diagnostic(JSON.stringify([other, answer])); assert.equal(other.reason, 'DELAYED', JSON.stringify(other)); assert.equal(withdrawn, true, 'the step was reached');
  assert.equal(f.state().admissionLapses.has(f.operationId), false, JSON.stringify(answer)); assert.notEqual(answer.status, 'NOT_DISPATCHED_AUTHORITY_LAPSED'); assert.equal(f.countCalls(), 0);
});

test('AG36 the operator\'s line comes before the permit: without the line there is no permit, and the line is filed under the history', { timeout: 60_000 }, async t => {
  const f = await withoutAnchoring(t, 'ag36'), home = join(f.directory, 'home'); let seen;
  await assert.rejects(reconcileFencedAdmission({ configFile: f.configFile, operationId: f.operationId, allowPossibleSecondSend: true }, historyFile => { seen = [historyFile, permits(f)]; throw new Error('no line'); }), /no line/);
  assert.deepEqual(seen, [f.config.historyFile, 0], 'asked before the permit is there'); assert.equal(permits(f), 0);
  if (process.platform === 'win32') return; // on Windows the store is one for the computer
  mkdirSync(home, { mode: 0o700 }); writeFileSync(join(home, 'operator-records'), 'in the way', { mode: 0o600 });
  const before = f.historyBytes(), refused = owner(f, '--allow-possible-second-send');
  assert.equal(refused.status, 2, refused.stdout); assert.equal(refused.stdout, ''); assert.match(refused.stderr, /"reason":"STORAGE_UNAVAILABLE"/); assert.match(refused.stderr, /no permit was given/);
  const told = JSON.parse(refused.stderr); assert.deepEqual([told.nextStep, told.command], Object.values(wayOutWithoutLine(f.config.historyFile)), 'the way out is there whole');
  assert.equal(permits(f), 0); assert.deepEqual(f.historyBytes(), before); rmSync(join(home, 'operator-records'));
  assert.equal(owner(f, '--allow-possible-second-send').status, 0); assert.equal(permits(f), 1);
  const lines = readdirSync(home, { recursive: true }).filter(p => p.endsWith('.jsonl')).flatMap(p => readFileSync(join(home, p), 'utf8').trim().split('\n')).map(l => JSON.parse(l)).filter(l => l.kind === 'owner-statement');
  assert.deepEqual(lines.map(l => [l.body.result, l.body.operationId, l.scope.history]), ['PERMIT_FOLLOWS', 'RECOVERY_PERMIT_ISSUED'].map(result => [result, f.operationId, f.config.historyFile]));
});

/** Sent once; then the history is put back to before the job's admission, and of the files of the sending only `left` remains. */
async function historyPutBack(t, label, left, by = inAnotherProcess) {
  const f = await relayStorageFixture(t, { label, expectedStickyRollbackClose: true }), folder = dirname(f.local.historyFile), base = basename(f.local.historyFile), old = join(f.directory, 'old-history'); mkdirSync(old);
  const files = () => readdirSync(folder, { withFileTypes: true }).filter(e => e.isFile() && e.name.startsWith(base) && !e.name.includes('lock')).map(e => e.name);
  for (const name of files()) copyFileSync(join(folder, name), join(old, name));
  const first = await f.open(); assert.equal((await run(first)).reason, 'DELAYED'); await first.close(); const byPermit = left.endsWith('used permit'), { attempt, report } = f.paths();
  if (byPermit) await permit(f); else f.persist();
  const sender = await f.open(byPermit ? { anchoring: undefined } : {}, by); assert.equal((await run(sender)).status, 'RESPONSE_RETAINED'); assert.equal(f.countCalls(), 1); await sender.close();
  if (left !== 'the attempt') rmSync(attempt); if (left !== 'a kept reply') rmSync(report);
  if (left !== 'a barrier record') rmSync(join(f.config.storage, 'barriers'), { recursive: true, force: true });
  if (!byPermit) for (const name of readdirSync(f.config.storage)) if (/recovery-/.test(name)) rmSync(join(f.config.storage, name));
  // The copy of the folder that is put back is from before the send, when the permit was not used yet.
  if (left === 'an unused permit') for (const name of readdirSync(f.config.storage)) if (name.endsWith('.recovery-used.json')) renameSync(join(f.config.storage, name), join(f.config.storage, name.replace('.recovery-used.', '.recovery-permit.')));
  for (const name of readdirSync(old)) copyFileSync(join(old, name), join(folder, name));
  assert.equal(f.state().intentAdmissions.has(f.operationId), false, 'the history is from before the admission');
  const there = [existsSync(attempt), existsSync(report), existsSync(join(f.config.storage, 'barriers')), readdirSync(f.config.storage).some(name => name.endsWith('.recovery-used.json')), permits(f) > 0];
  assert.deepEqual(there, ['the attempt', 'a kept reply', 'a barrier record', 'a used permit', 'an unused permit'].map(one => one === left), 'only this trace is left'); return f;
}
for (const left of ['a barrier record', 'a used permit', 'an unused permit', 'a kept reply', 'the attempt']) for (const anchored of [true, false])
  test(`AG37 the history was put back to before the admission, and ${left} is still in the folder, ${anchored ? 'with' : 'without'} live anchoring: the job is not admitted again, nothing is signed or sent, and no answer says that it was not sent`, { timeout: 60_000 }, async t => {
    const f = await historyPutBack(t, 'ag37', left), g = await f.open(anchored ? {} : { anchoring: undefined }), before = f.historyBytes(), status = () => g.status('create_incident_ticket');
    const refused = () => g.run('create_incident_ticket', relayTitle, NOT_CURRENT);
    for (const ask of [status, () => run(g), status, refused, () => { f.persist(); return run(g); }, status]) neverNotSent(await ask());
    await f.owner.revoke('write'); const answer = await run(g); neverNotSent(answer); t.diagnostic(JSON.stringify([answer.status, answer.reason]));
    assert.equal(f.state().intentAdmissions.has(f.operationId), false); assert.equal(f.state().admissionLapses.has(f.operationId), false); assert.equal(f.countCalls(), 1);
    assert.ok(f.historyBytes().subarray(0, before.length).equals(before)); assert.equal(f.state().events.some(e => e.data?.intentId === f.operationId), false, 'nothing about this job is signed');
  });

test('AG40 the history was put back to before the admission, and the attempt is there but can not be looked at: a call that is refused before it begins does not say that nothing was sent', { timeout: 60_000 }, async t => {
  const f = await historyPutBack(t, 'ag40', 'the attempt'), g = await f.open(), { attempt } = f.paths(), lstat = fs.lstatSync; let asked = 0;
  fs.lstatSync = (path, ...rest) => { if (String(path) === attempt) { asked++; throw Object.assign(new Error('injected storage failure'), { code: 'EIO' }); } return lstat(path, ...rest); }; syncBuiltinESMExports();
  let refused; try { refused = await g.run('create_incident_ticket', relayTitle, NOT_CURRENT); } finally { fs.lstatSync = lstat; syncBuiltinESMExports(); }
  assert.ok(asked > 0, 'the attempt was asked for'); neverNotSent(refused); assert.equal(refused.mayHaveCommitted, true, JSON.stringify(refused)); assert.equal(f.countCalls(), 1);
});

test('AG41 the history goes back under a running gateway, and an unused permit is there: the answer does not say that nothing was sent', { timeout: 60_000 }, async t => {
  const f = await withoutAnchoring(t, 'ag41'); await permit(f); const g = await f.open(), whole = f.historyBytes();
  writeFileSync(f.local.historyFile, whole.subarray(0, whole.lastIndexOf(10, whole.length - 2) + 1), { mode: 0o600 });
  const answer = await run(g); t.diagnostic(JSON.stringify(answer)); neverNotSent(answer); assert.equal(answer.reason, 'HISTORY_DIVERGED'); assert.equal(f.countCalls(), 0);
});

// Two gateways of one process on one folder. What one of them sent, the other must not sign as not sent, also when every file of the sending is lost.
for (const ended of [true, false]) test(`AG42 a second gateway of this process sends the job and all its files are lost, the first ${ended ? 'has ended the run that admitted the job' : 'is still in the run that admitted the job'}: the access withdrawn, the first signs nothing`, { timeout: 60_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'ag42' }), one = await f.open(), two = await f.open(), { attempt, report } = f.paths(); let sent, begun = ended;
  const send = async () => { f.persist(); sent = await run(two); assert.ok(!existsSync(attempt) && !existsSync(report)); await f.owner.revoke('write'); };
  if (ended) assert.equal((await run(one)).reason, 'DELAYED');
  setH2AwaitHook(name => {
    if (name === 'DISPATCH_START') { for (const path of [attempt, report, join(f.config.storage, 'barriers')]) rmSync(path, { recursive: true, force: true }); return; }
    if (name === 'gateway/await-018' && !begun) { begun = true; return send(); }
  });
  let answer; try { if (ended) await send(); answer = await run(one); } finally { setH2AwaitHook(undefined); }
  t.diagnostic(JSON.stringify([sent, answer])); assert.equal(sent.status, 'OUTCOME_UNKNOWN', JSON.stringify(sent)); assert.equal(f.countCalls(), 1);
  assert.equal(f.state().admissionLapses.has(f.operationId), false, JSON.stringify(answer)); assert.notEqual(answer.status, 'NOT_DISPATCHED_AUTHORITY_LAPSED');
});

test('AG42 the second gateway of this process still waits for the reply when all files of its sending are lost: the access withdrawn, the first signs nothing', { timeout: 60_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'ag42w' }), one = await f.open(), two = await f.open(), { attempt } = f.paths(), out = Promise.withResolvers(); let begun = false, second, ended = false;
  writeFileSync(join(dirname(f.configFile), 'tickets.control.json'), JSON.stringify({ delay: 3000 }), { mode: 0o600 });
  setH2AwaitHook(name => {
    if (name === 'DISPATCH_START') { for (const path of [attempt, join(f.config.storage, 'barriers')]) rmSync(path, { recursive: true, force: true }); out.resolve(); return; }
    if (name === 'gateway/await-018' && !begun) { begun = true; return (async () => { f.persist(); second = run(two).finally(() => { ended = true; }); await Promise.race([out.promise, second]); await f.owner.revoke('write'); })(); }
  });
  let answer, waiting; try { answer = await run(one); waiting = !ended; } finally { setH2AwaitHook(undefined); }
  const sent = await second; t.diagnostic(JSON.stringify([waiting, sent, answer])); assert.ok(waiting, 'the first gateway answered while the second one still waited'); assert.equal(f.countCalls(), 1);
  assert.equal(f.state().admissionLapses.has(f.operationId), false, JSON.stringify(answer)); assert.notEqual(answer.status, 'NOT_DISPATCHED_AUTHORITY_LAPSED');
});

test('AG44 what the owner is told to run names the real path, on Windows too, as one word for its shells; a path that no shell shows safely is left to the owner', () => {
  const history = String.raw`C:\Users\Ann Lee\case\history.jsonl`, windows = wayOutWithoutLine(history, 'win32'), linux = wayOutWithoutLine('/srv/a case/h.jsonl', 'linux');
  assert.equal(windows.command, `irontrellis brief --history "${history}"`);
  assert.ok(windows.ifTheRecordFolderIsMissing.includes(`irontrellis windows approve-helper --history "${history}" --once`)); assert.match(windows.ifTheRecordFolderIsMissing, /also approves one key rotation/);
  assert.ok(windows.ifTheRecordFolderIsMissing.includes(`irontrellis windows revoke-helper --history "${history}"`));
  assert.equal(linux.command, "irontrellis doctor '/srv/a case/h.jsonl' --offline"); assert.equal(linux.ifTheRecordFolderIsMissing, undefined);
  assert.equal(ownerSteps('permit', String.raw`C:\case\gateway.json`, 'op', 'key', 'win32').command, String.raw`irontrellis-mcp-ops reconcile-fenced --config "C:\case\gateway.json" --operation op --allow-possible-second-send`);
  for (const odd of ['a"b', '%PATH%', '$x', 'a`b', 'a\nb', 'a\u{201d}b', 'a\u{202e}b', 'case\\']) assert.equal(wayOutWithoutLine('C:\\' + odd, 'win32').command, 'irontrellis brief --history <history>', JSON.stringify(odd));
  assert.ok(NO_LINE_NO_PERMIT.length <= 300, 'longer texts are cut before they are shown');
});

test('AG38 a kept reply without its attempt, the job admitted: never sent again, also not by the owner\'s option, and never closed as not sent', { timeout: 60_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'ag38' }), g = await f.open(); assert.equal((await run(g)).reason, 'DELAYED'); f.persist(); await g.close();
  writeFileSync(f.paths().report, '{}', { mode: 0o600 }); const h = await f.open(), before = f.historyBytes();
  for (const one of await answers(h)) { neverNotSent(one); assert.equal(one.status, 'OUTCOME_UNKNOWN', JSON.stringify(one)); }
  for (const options of [{}, { allowPossibleSecondSend: true }, { providerShowsNoCall: true }]) await assert.rejects(command(f, options), error => error.code === 'DISPATCH_STARTED');
  assert.equal(permits(f), 0); assert.deepEqual(f.historyBytes(), before); assert.equal(f.countCalls(), 0);
});

for (const mark of ['a local stop', 'an unused permit']) test(`AG39 ${mark}, the access withdrawn, the session's key still there: the owner's command signs nothing with that key without the owner's word`, { timeout: 60_000 }, async t => {
  const { f } = await barrierOnly(t, 'ag39'); if (mark === 'a local stop') ambiguousStop(f); else await permit(f);
  await f.owner.revoke('write'); assert.ok(existsSync(f.config.keyFile)); await asksFirst(f); assert.equal(f.state().admissionLapses.has(f.operationId), false);
  assert.equal((await command(f, { providerShowsNoCall: true })).status, 'NOT_DISPATCHED_AUTHORITY_LAPSED');
});

test('AG16 after a new start of the gateway a job that only waited is shown as before, without a doubt; with the report it is sent once', { timeout: 60_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'ag16' }), first = await f.open(); assert.equal((await run(first)).reason, 'DELAYED'); await first.close();
  const g = await f.open(), shown = g.status('create_incident_ticket');
  assert.deepEqual([shown.status, shown.reason, shown.dispatchPerformed, shown.mayHaveCommitted], ['NOT_DISPATCHED', 'NOT_STARTED', false, undefined], JSON.stringify(shown));
  f.persist(); assert.equal((await run(g)).status, 'RESPONSE_RETAINED'); assert.equal(f.countCalls(), 1);
});

/** Sent while the relay was off; the reply and the files of the attempt are lost; then the relay is turned on and the job runs again, which writes the late entry. */
async function lateEntry(t, label, { anchored, expiresAfterMs = 60_000, relay = true, keepUsedPermit = false, by = inAnotherProcess }) {
  const f = await relayStorageFixture(t, { label });
  const first = await f.open(); assert.equal((await run(first)).reason, 'DELAYED'); await first.close();
  if (anchored) f.persist(); else await permit(f); // the host turned anchoring off: the job, admitted before, is sent with the owner's permit
  const sender = await f.open(anchored ? {} : { anchoring: undefined }, by), { attempt, report } = f.paths();
  setH2AwaitHook(name => { if (name === 'DISPATCH_START') writeFileSync(report, 'in the way', { mode: 0o600 }); }); // the provider gets the call, its reply can't be kept
  try { assert.equal((await run(sender)).status, 'OUTCOME_UNKNOWN'); } finally { setH2AwaitHook(undefined); }
  assert.equal(f.countCalls(), 1); await sender.close(); rmSync(attempt); rmSync(report);
  if (!keepUsedPermit) for (const name of readdirSync(f.config.storage)) if (/\.recovery-(permit|used)\.json$/.test(name)) rmSync(join(f.config.storage, name)); // the used permit is lost too
  for (const name of readdirSync(f.anchoring.reportDirectory)) if (/^[0-9a-f]{64}\.json$/.test(name)) rmSync(join(f.anchoring.reportDirectory, name)); // so the next run waits
  const operator = relay ? await f.installOperator() : undefined;
  if (relay) await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: label });
  const g = await f.open(relay ? { relay: { expiresAfterMs } } : {}), waited = await run(g); t.diagnostic(JSON.stringify([waited.status, waited.reason, waited.mayHaveCommitted]));
  return { f, g, operator, waited };
}
for (const anchored of [true, false]) test(`AG20 sent ${anchored ? 'with' : 'without'} live anchoring, everything on this machine lost, and the relay entry written afterwards: nothing is signed without the owner`, { timeout: 60_000 }, async t => {
  const { f, g } = await lateEntry(t, 'ag20', { anchored }); const entry = f.state().relays.get(f.operationId);
  if (entry !== undefined) assert.equal(entry.reportDigest, undefined); t.diagnostic(entry === undefined ? 'no late entry was written' : `the late entry is ${entry.status}`);
  await f.owner.revoke('write'); const answer = await run(g); t.diagnostic(JSON.stringify([answer.status, answer.reason]));
  if (anchored) neverNotSent(answer);
  assert.equal(f.state().admissionLapses.has(f.operationId), false); await g.close(); rmSync(f.config.keyFile);
  await asksFirst(f); assert.equal(f.state().admissionLapses.has(f.operationId), false); assert.equal(f.countCalls(), 1);
});

/** After a used permit the command says the same with every option, says what to do instead, and changes nothing. */
async function noOptionHelps(f) {
  const before = f.historyBytes(), files = readdirSync(f.config.storage).sort();
  for (const options of [{}, { allowPossibleSecondSend: true }, { providerShowsNoCall: true }]) {
    const said = await command(f, options); assert.equal(said.status, 'OUTCOME_UNKNOWN', JSON.stringify(said)); assert.equal(said.businessKey, 'incident:42:ticket');
    assert.match(said.notice, /no second permit, and neither option changes that/); assert.match(said.notice, /start it as a new operation, with a new business key/);
  }
  assert.deepEqual(f.historyBytes(), before); assert.deepEqual(readdirSync(f.config.storage).sort(), files);
}
for (const relay of [false, true]) test(`AG22 ${relay ? 'with a relay' : 'with live anchoring'}: a used permit without the attempt file shows that a send had begun: outcome unknown, not sent again, nothing signed`, { timeout: 60_000 }, async t => {
  const { f, g, waited } = await lateEntry(t, 'ag22', { anchored: false, relay, keepUsedPermit: true });
  assert.equal(readdirSync(f.config.storage).filter(name => name.endsWith('.recovery-used.json')).length, 1); assert.equal(barriers(f), 0);
  const before = f.historyBytes(); f.persist(); // the report is there: without the used permit the next run would send
  for (const one of [waited, g.status('create_incident_ticket'), await run(g), g.status('create_incident_ticket')]) {
    neverNotSent(one); assert.deepEqual([one.status, one.reason, one.mayHaveCommitted], ['OUTCOME_UNKNOWN', 'RECOVERY_PERMIT_INVALID', true], JSON.stringify(one));
    assert.match(one.notice, /starts it as a new operation/); assert.doesNotMatch(one.notice, /reconcile-fenced/, 'no command helps here');
  }
  assert.equal(f.countCalls(), 1, 'it is not sent again'); assert.equal(barriers(f), 0); assert.deepEqual(f.historyBytes(), before, 'nothing is signed, no relay entry either');
  const refused = await g.run('create_incident_ticket', relayTitle, NOT_CURRENT); neverNotSent(refused); assert.equal(refused.mayHaveCommitted, true, JSON.stringify(refused));
  // The owner's command knows the used permit too: neither option gives another send.
  await noOptionHelps(f);
  await f.owner.revoke('write'); const answer = await run(g); neverNotSent(answer); assert.equal(answer.status, 'OUTCOME_UNKNOWN', JSON.stringify(answer));
  assert.equal(f.state().admissionLapses.has(f.operationId), false); assert.equal(f.countCalls(), 1); assert.equal(existsSync(stoppingPath(f.config.storage, f.operationId)), false);
});

test('AG26 a used permit beside a local stop: the owner is not sent to an option that can only refuse; the stop stays', { timeout: 60_000 }, async t => {
  const { f, g } = await lateEntry(t, 'ag26', { anchored: false, relay: false, keepUsedPermit: true }); await g.close(); ambiguousStop(f);
  await noOptionHelps(f); assert.equal(existsSync(stoppingPath(f.config.storage, f.operationId)), true); assert.equal(permits(f), 0); assert.equal(f.countCalls(), 1);
});

test('AG23 with live anchoring a permit that was given and not used changes nothing for a job that only waited', { timeout: 60_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'ag23' }), first = await f.open(); assert.equal((await run(first)).reason, 'DELAYED'); await first.close();
  await permit(f); const g = await f.open(), waited = await run(g); assert.deepEqual([waited.status, waited.reason, waited.mayHaveCommitted], ['DELAYED', 'DELAYED', undefined], JSON.stringify(waited));
  f.persist(); assert.equal((await run(g)).status, 'RESPONSE_RETAINED'); assert.equal(f.countCalls(), 1);
});

// The entry was written after the call was sent. Its end is signed too, by the session or by the operator: that record may say only what
// they know (the deadline passed; the operator gave the command), and the job stays open for the owner's word.
for (const how of ['EXPIRED', 'CANCELLED']) test(`AG21 the late entry of a job that was sent ends as ${how}: the signed record says nothing about the call, and nothing is closed without the owner`, { timeout: 60_000 }, async t => {
  const { f, g, operator: signer } = await lateEntry(t, 'ag21', { anchored: false, expiresAfterMs: how === 'EXPIRED' ? 1_000 : 60_000 }), before = f.state().events.length;
  assert.equal(f.state().relays.get(f.operationId).status, 'PENDING');
  if (how === 'EXPIRED') await new Promise(resolve => setTimeout(resolve, Math.max(0, f.state().relays.get(f.operationId).expiresAt - Date.now()) + 50));
  else {
    const operator = await openRelayOperator({ ...f.local, session: signer.session, credential: signer.pair.credential, signHash: signer.signHash, storageBinding: f.binding() }, { dispatchNotStarted: f.hostDispatchNotStarted });
    try { await operator.record({ intentId: f.operationId, kind: 'CANCELLED', commandId: 'ag21-cancel', reason: 'ag21' }); } finally { await operator.close(); }
  }
  const answer = await run(g), shown = g.status('create_incident_ticket'), added = f.state().events.slice(before); t.diagnostic(JSON.stringify(answer)); t.diagnostic(JSON.stringify([shown.status, shown.reason, shown.message]));
  assert.deepEqual(added.map(e => [e.type, e.data.kind]), [['RELAY_COMPENSATION_RECORDED', how]], 'only the end of the wait is signed');
  assert.deepEqual([answer.message, answer.nextStep], endOf(how, NO_RECORD)); assert.deepEqual(await queued(f), endOf(how, NO_RECORD));
  t.diagnostic(JSON.stringify(Object.keys(added[0].data))); assert.doesNotMatch(JSON.stringify(added[0].data), /dispatch|sent/i);
  await f.owner.revoke('write'); await run(g); assert.equal(f.state().admissionLapses.has(f.operationId), false); await g.close(); rmSync(f.config.keyFile);
  await asksFirst(f); assert.equal(f.state().admissionLapses.has(f.operationId), false); assert.equal(f.countCalls(), 1);
});

test('AG24 an operator cancels a job with a barrier record: the command and the queue say that it may already have been sent', { timeout: 60_000 }, async t => {
  const { f, operator } = await barrierOnly(t, 'ag24', { relay: true });
  const done = await relayCancel({ configFile: f.configFile, operationId: f.operationId, commandId: 'ag24-cancel', operatorSession: operator.session, operatorKey: operator.keyFile, reason: 'ag24' });
  assert.equal(done.status, 'RECORDED', JSON.stringify(done)); assert.deepEqual([done.relay.reason, done.relay.nextStep], endOf('CANCELLED', MAYBE_SENT)); assert.deepEqual(await queued(f), endOf('CANCELLED', MAYBE_SENT));
  const g = await f.open({ relay: { expiresAfterMs: 60_000 } }), answer = await run(g); neverNotSent(answer); t.diagnostic(JSON.stringify(answer)); assert.equal(f.countCalls(), 0);
});

test('AG25 an operator cancels a job that only waited: this machine has no record of a send, and a view without the folder does not claim that', { timeout: 60_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'ag25' }), operator = await f.installOperator(); await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'ag25' });
  const g = await f.open({ relay: { expiresAfterMs: 60_000 } }); assert.equal((await run(g)).reason, 'DELAYED');
  const done = await relayCancel({ configFile: f.configFile, operationId: f.operationId, commandId: 'ag25-cancel', operatorSession: operator.session, operatorKey: operator.keyFile, reason: 'ag25' });
  assert.deepEqual([done.relay.reason, done.relay.nextStep], endOf('CANCELLED', NO_RECORD)); assert.deepEqual(await queued(f), endOf('CANCELLED', NO_RECORD));
  assert.deepEqual(await queued(f, { historyFile: f.local.historyFile }), endOf('CANCELLED', MAYBE_SENT));
  const answer = await run(g); assert.deepEqual([answer.reason, answer.message, answer.nextStep], ['RELAY_CANCELLED', ...endOf('CANCELLED', NO_RECORD)]); assert.equal(f.countCalls(), 0);
});

test('AG18 the history goes back while the barrier record is there and the attempt is not: the outcome is unknown, and the older history proves nothing', { timeout: 60_000 }, async t => {
  const { f, overrides } = await barrierOnly(t, 'ag18'), g = await f.open(overrides), whole = f.historyBytes();
  writeFileSync(f.local.historyFile, whole.subarray(0, whole.lastIndexOf(10, whole.length - 2) + 1), { mode: 0o600 });
  const answer = await run(g); assert.deepEqual([answer.status, answer.reason, answer.mayHaveCommitted], ['OUTCOME_UNKNOWN', 'HISTORY_DIVERGED', true], JSON.stringify(answer));
  neverNotSent(answer); assert.equal(f.countCalls(), 0); assert.equal(existsSync(f.paths().attempt), false);
});

test('AG19 a damaged barrier record is still a record: nothing is sent, and run and status say that the outcome is unknown', { timeout: 60_000 }, async t => {
  const { f, overrides } = await barrierOnly(t, 'ag19'); writeFileSync(f.paths().barrier, '{}', { mode: 0o600 });
  const g = await f.open(overrides), before = g.status('create_incident_ticket'), answer = await run(g), after = g.status('create_incident_ticket');
  for (const one of [before, answer, after]) { neverNotSent(one); assert.deepEqual([one.status, one.reason], ['OUTCOME_UNKNOWN', 'ADMISSION_MISMATCH'], JSON.stringify(one)); }
  assert.equal(f.countCalls(), 0); assert.equal(existsSync(f.paths().attempt), false);
});

test('AG17 a relay job that only waited, no barrier record: after a new start, with the access withdrawn, run and status answer as before', { timeout: 60_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'ag17' }), operator = await f.installOperator(), overrides = { relay: { expiresAfterMs: 60_000 } };
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'ag17' });
  const first = await f.open(overrides); assert.equal((await run(first)).reason, 'DELAYED'); await first.close(); await f.owner.revoke('write');
  const g = await f.open(overrides), answer = await run(g); t.diagnostic(JSON.stringify(answer));
  assert.equal(answer.status, 'NOT_DISPATCHED', JSON.stringify(answer)); assert.equal(answer.dispatchPerformed, false); assert.equal(f.countCalls(), 0);
  assert.equal(g.status('create_incident_ticket').dispatchPerformed, false);
});

test('AG14 what happens today, a named gap: a job from before anchoring was turned on leaves no barrier record, looks like one that only waited, and is sent', { timeout: 60_000 }, async t => {
  // The files are the same as after a call without anchoring whose reply and attempt file were lost. No file tells the two apart.
  const f = await withoutAnchoring(t, 'ag14'), g = await f.open({ anchoring: undefined }); needsPermit(f, await run(g)); await g.close();
  f.persist(); const anchored = await f.open(), answer = await run(anchored);
  assert.equal(answer.status, 'RESPONSE_RETAINED', JSON.stringify(answer)); assert.equal(f.countCalls(), 1);
});

/** The machine's clock is behind the history: the command can't establish whether the access is current. */
const CLOCK_BEHIND = ['--import', new URL('./support/clock-a-day-behind.mjs', import.meta.url).href];
const PERMIT = '--allow-possible-second-send', CLOSE = '--provider-shows-no-call', NO_STORE = process.platform === 'win32' && 'a permit, and a closure on the owner\'s word, need the record file of this account; AG8 has the Windows answer';
const withdrawn = async t => { const f = await withoutAnchoring(t, 'ag43'); await f.owner.revoke('write'); rmSync(f.config.keyFile); return f; };
for (const [what, exit, status, prepare, args, { node = [], skip = false } = {}] of [
  ['a permit is given', 0, 'RECOVERY_PERMIT_ISSUED', t => withoutAnchoring(t, 'ag43'), [PERMIT], { skip: NO_STORE }],
  ['an unused permit is renewed', 0, 'RECOVERY_PERMIT_RENEWED', async t => { const f = await withoutAnchoring(t, 'ag43'); await permit(f); return f; }, [PERMIT], { skip: NO_STORE }],
  ['a stop is cleared by a permit', 0, 'AMBIGUOUS_STOP_CLEARED', async t => { const f = await withoutAnchoring(t, 'ag43'); ambiguousStop(f); return f; }, [PERMIT], { skip: NO_STORE }],
  ['the job is closed', 0, 'NOT_DISPATCHED_AUTHORITY_LAPSED', withdrawn, [CLOSE], { skip: NO_STORE }],
  ['the job was closed before', 0, 'NOT_DISPATCHED_AUTHORITY_LAPSED', async t => { const f = await withdrawn(t); await command(f, { providerShowsNoCall: true }); return f; }, []],
  ...[[], [PERMIT], [CLOSE]].map(args => [`the permit was used${args.length ? `, ${args}` : ''}`, 2, 'OUTCOME_UNKNOWN', async t => (await lateEntry(t, 'ag43', { anchored: false, relay: false, keepUsedPermit: true })).f, args]),
  ['the permit is unreadable', 2, 'OUTCOME_UNKNOWN', async t => { const f = await withoutAnchoring(t, 'ag43'); await permit(f);
    writeFileSync(join(f.config.storage, readdirSync(f.config.storage).find(name => name.endsWith('.recovery-permit.json'))), 'unreadable'); return f; }, []],
  ['a stop is kept, because the access is not established', 2, 'AMBIGUOUS_STOP_RETAINED', async t => { const f = await withoutAnchoring(t, 'ag43'); ambiguousStop(f); return f; }, [], { node: CLOCK_BEHIND }],
]) test(`AG43 the command ends with ${exit}: ${what}`, { timeout: 60_000, skip }, async t => {
  const f = await prepare(t); mkdirSync(join(f.directory, 'home'), { recursive: true, mode: 0o700 });
  const before = f.historyBytes(), files = readdirSync(f.config.storage).sort(), done = ownerOn(node, f, ...args);
  assert.equal(JSON.parse(done.stdout || '{}').status, status, done.stdout + done.stderr); assert.equal(done.status, exit, done.stdout);
  if (exit === 2) { assert.deepEqual(f.historyBytes(), before, 'nothing was changed'); assert.deepEqual(readdirSync(f.config.storage).sort(), files); }
});
for (const [what, prepare] of [
  ['the owner signs, the session\'s key is gone', withdrawn],
  ['the session signs, after a local stop', async t => { const { f } = await barrierOnly(t, 'ag65'); ambiguousStop(f); await f.owner.revoke('write'); return f; }],
  ['the session signs, beside an unused permit', async t => { const { f } = await barrierOnly(t, 'ag65'); await permit(f); await f.owner.revoke('write'); return f; }],
]) test(`AG65 the operator's line comes before a closure on the owner's word: without the line nothing is signed (${what})`, { timeout: 60_000 }, async t => {
  const f = await prepare(t), home = join(f.directory, 'home'), seen = [], closed = () => f.state().admissionLapses.has(f.operationId), files = () => readdirSync(f.config.storage).sort();
  const before = f.historyBytes(), kept = files(), same = () => { assert.equal(closed(), false, 'nothing is signed'); assert.deepEqual(f.historyBytes(), before); assert.deepEqual(files(), kept); };
  await assert.rejects(reconcileFencedAdmission({ configFile: f.configFile, operationId: f.operationId, providerShowsNoCall: true }, (...asked) => { seen.push([...asked, closed()]); throw new Error('no line'); }), /no line/);
  assert.deepEqual(seen, [[f.config.historyFile, 'close', false]], 'asked once, before the closure'); same();
  if (process.platform === 'win32') return; // on Windows the store is one for the computer
  mkdirSync(home, { recursive: true, mode: 0o700 }); writeFileSync(join(home, 'operator-records'), 'in the way', { mode: 0o600 });
  const refused = owner(f, CLOSE); assert.equal(refused.status, 2, refused.stdout); assert.equal(refused.stdout, ''); assert.match(refused.stderr, /"reason":"STORAGE_UNAVAILABLE"/); assert.ok(refused.stderr.includes(NO_LINE_NO_CLOSURE), refused.stderr);
  const told = JSON.parse(refused.stderr); assert.deepEqual([told.nextStep, told.command], Object.values(wayOutWithoutLine(f.config.historyFile)), 'the way out is there whole'); same();
  rmSync(join(home, 'operator-records')); const done = owner(f, CLOSE); assert.equal(done.status, 0, done.stdout + done.stderr); assert.equal(closed(), true);
  const lines = readdirSync(home, { recursive: true }).filter(p => p.endsWith('.jsonl')).flatMap(p => readFileSync(join(home, p), 'utf8').trim().split('\n')).map(l => JSON.parse(l)).filter(l => l.kind === 'owner-statement');
  assert.deepEqual(lines.map(l => [l.body.option, l.body.result, l.body.operationId, l.scope.history]), ['CLOSURE_FOLLOWS', 'NOT_DISPATCHED_AUTHORITY_LAPSED'].map(result => [CLOSE, result, f.operationId, f.config.historyFile]));
});
test('AG67 the access is withdrawn and the session\'s key file is still there: the command names the key and signs nothing; with the file moved away the job is closed, as the guide says', { timeout: 60_000 }, async t => {
  const f = await withoutAnchoring(t, 'ag67'), key = f.config.keyFile, away = join(f.directory, 'session.key.away'), before = f.historyBytes(); await f.owner.revoke('write');
  const withdrawnBytes = f.historyBytes(); assert.notDeepEqual(withdrawnBytes, before); let asked = 0;
  const close = () => reconcileFencedAdmission({ configFile: f.configFile, operationId: f.operationId, providerShowsNoCall: true }, () => { asked += 1; });
  await assert.rejects(close(), error => { t.diagnostic(error.code + ': ' + error.message); return error.code === 'KEY_UNAVAILABLE'; }); assert.deepEqual(f.historyBytes(), withdrawnBytes); assert.equal(asked, 0, 'no line for a closure that can\'t follow');
  renameSync(key, away); assert.equal((await close()).status, 'NOT_DISPATCHED_AUTHORITY_LAPSED'); assert.equal(asked, 1); renameSync(away, key); assert.equal(f.countCalls(), 0);
});
// The witness gets the closure's head only after the closure is written, and shows another history from then on.
test('AG64 the closure is written, and the check after it finds a problem at the witness: the command says that it is written, and ends with 4', { timeout: 60_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'ag64', expectedStickySplitViewClose: true }), g = await f.open(); assert.equal((await run(g)).reason, 'DELAYED'); await g.close();
  let armed = false; const witness = await startFakeWitness({ name: 'ag64', observeRequest: (method, path) => { if (armed && method === 'POST' && path.endsWith('/heads')) { armed = false; witness.splitView(); } } }); f.addCleanup(() => witness.close());
  await f.owner.addWitness({ url: witness.url, verifierKey: witness.verifierKey }, { mode: 'async' }); await f.owner.revoke('write'); await f.owner.flush(); rmSync(f.config.keyFile);
  mkdirSync(join(f.directory, 'home'), { recursive: true, mode: 0o700 }); armed = true;
  // Not spawnSync: the witness in this process has to answer the command.
  const done = await new Promise(resolve => {
    const child = spawn(process.execPath, [cli, 'reconcile-fenced', '--config', f.configFile, '--operation', f.operationId, CLOSE], { env: { ...process.env, HOME: join(f.directory, 'home'), IRONTRELLIS_HOME: join(f.directory, 'home') } }); let stdout = '', stderr = '';
    child.stdout.on('data', chunk => { stdout += chunk; }); child.stderr.on('data', chunk => { stderr += chunk; }); child.on('close', status => resolve({ status, stdout, stderr }));
  });
  t.diagnostic(done.stdout + done.stderr); assert.equal(armed, false, 'SETUP: the witness was asked after the closure');
  assert.equal(f.state().admissionLapses.has(f.operationId), true, 'the closure is in the history'); assert.equal(done.status, 4, done.stdout + done.stderr);
  const said = JSON.parse(done.stdout); assert.deepEqual([said.status, said.written, said.operationId], ['WRITTEN_PENDING', true, f.operationId]); assert.match(said.detail, /WITNESS_SPLIT_VIEW/); assert.equal(f.countCalls(), 0);
});
// What one process has sent it does not send again, also when every file of the sending is gone. Only a permit that the owner gave after that sends it once more.
/** The provider gets the call and its reply can't be kept; the gateway is then as after a lost reply. */
async function sentReplyLost(f, g) {
  setH2AwaitHook(name => { if (name === 'DISPATCH_START') writeFileSync(f.paths().report, 'in the way', { mode: 0o600 }); });
  try { return await run(g); } finally { setH2AwaitHook(undefined); }
}
/** Every file that a sending leaves for this job: the attempt, the reply, its barrier records, a used permit. */
function loseSending(f) {
  const { attempt, report } = f.paths(), folder = join(f.config.storage, 'barriers');
  for (const path of [attempt, report, attempt.replace(/\.attempt\.json$/, '.recovery-used.json')]) rmSync(path, { force: true });
  if (existsSync(folder)) for (const name of readdirSync(folder)) if (basename(attempt).startsWith(name)) rmSync(join(folder, name), { recursive: true });
  assert.equal(barriers(f), 0);
}
for (const relay of [false, true]) for (const how of ['the same gateway', 'a second gateway of this process']) test(`AG45 sent ${relay ? 'with a relay' : 'without a relay'}, all files of the sending lost, and a report is there: ${how} does not send it again`, { timeout: 60_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'ag45' }), overrides = relay ? { relay: { expiresAfterMs: 60_000 } } : {};
  if (relay) { const operator = await f.installOperator(); await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'ag45' }); }
  const one = await f.open(overrides), g = how === 'the same gateway' ? one : await f.open(overrides);
  assert.equal((await run(one)).reason, 'DELAYED'); f.persist(); assert.equal((await sentReplyLost(f, one)).status, 'OUTCOME_UNKNOWN'); assert.equal(f.countCalls(), 1); loseSending(f);
  const before = f.historyBytes(), answers = [g.status('create_incident_ticket'), await run(g), g.status('create_incident_ticket'), await run(g)];
  t.diagnostic(JSON.stringify(answers.map(a => [a.status, a.reason]))); assert.equal(f.countCalls(), 1, 'one call, not two');
  for (const one of answers) { neverNotSent(one); assert.deepEqual([one.status, one.reason, one.mayHaveCommitted], ['OUTCOME_UNKNOWN', 'RECOVERY_PERMIT_REQUIRED', true], JSON.stringify(one)); assert.match(one.notice, /reconcile-fenced/); }
  assert.equal(barriers(f), 0, 'no barrier record is written either'); assert.equal(existsSync(f.paths().attempt), false); assert.deepEqual(f.historyBytes(), before);
});
/** The owner's command on a machine whose clock is ahead. */
async function permitAhead(f, ms) { const now = Date.now; Date.now = () => now() + ms; try { await permit(f); } finally { Date.now = now; } }
const permitFile = f => join(f.config.storage, readdirSync(f.config.storage).find(name => name.endsWith('.recovery-permit.json')));
const until = time => new Promise(resolve => setTimeout(resolve, Math.max(0, time - Date.now()) + 20));
for (const anchored of [true, false]) for (const ahead of anchored ? [0, 3_000] : [0]) test(`AG46 sent ${anchored ? 'with' : 'without'} live anchoring, then an older copy of the folder is put back that holds an unused permit${ahead ? ', given while the clock was ahead' : ''}: that permit is no permission for a second call`, { timeout: 60_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'ag46' }), first = await f.open(); assert.equal((await run(first)).reason, 'DELAYED'); await first.close();
  await permitAhead(f, ahead); const copy = join(f.directory, 'permit-copy.json'), kept = permitFile(f); copyFileSync(kept, copy);
  if (anchored) f.persist(); const g = await f.open(anchored ? {} : { anchoring: undefined });
  assert.equal((await sentReplyLost(f, g)).status, 'OUTCOME_UNKNOWN'); assert.equal(f.countCalls(), 1); loseSending(f); copyFileSync(copy, kept); chmodSync(kept, 0o600);
  if (ahead) await until(JSON.parse(readFileSync(kept, 'utf8')).expiresAt - 15 * 60_000); // its time is after the send, and the clock is past it: only "seen before" is left
  const answers = [await run(g), g.status('create_incident_ticket')]; t.diagnostic(JSON.stringify(answers.map(a => [a.status, a.reason])));
  assert.equal(f.countCalls(), 1, 'one call, not two'); for (const one of answers) { neverNotSent(one); assert.equal(one.status, 'OUTCOME_UNKNOWN'); } assert.equal(answers[0].reason, 'RECOVERY_PERMIT_INVALID');
});
test('AG46 a permit from before the send that this process never saw: its time is before the send, so it is no permission', { timeout: 60_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'ag46u' }), first = await f.open(); assert.equal((await run(first)).reason, 'DELAYED'); await first.close();
  await permit(f); const copy = join(f.directory, 'permit-copy.json'), kept = permitFile(f); renameSync(kept, copy); f.persist(); const g = await f.open();
  assert.equal((await sentReplyLost(f, g)).status, 'OUTCOME_UNKNOWN'); loseSending(f); renameSync(copy, kept);
  const answer = await run(g); assert.equal(f.countCalls(), 1, 'one call, not two'); neverNotSent(answer); assert.equal(answer.reason, 'RECOVERY_PERMIT_INVALID', JSON.stringify(answer));
});
test('AG49 a permit whose time lies ahead of the clock does not count yet and is not used up; once the clock is past it, it sends the job once', { timeout: 60_000 }, async t => {
  const f = await withoutAnchoring(t, 'ag49'); await permitAhead(f, 5_000); const g = await f.open({ anchoring: undefined }), early = await run(g);
  neverNotSent(early); assert.equal(early.reason, 'RECOVERY_PERMIT_INVALID', JSON.stringify(early)); assert.equal(f.countCalls(), 0); assert.equal(permits(f), 1, 'the permit is still there');
  await until(JSON.parse(readFileSync(permitFile(f), 'utf8')).expiresAt - 15 * 60_000); assert.equal((await run(g)).status, 'RESPONSE_RETAINED'); assert.equal(f.countCalls(), 1);
});
for (const anchored of [true, false]) test(`AG52 a permit from ten minutes ahead, ${anchored ? 'with' : 'without'} live anchoring: the gateway does not accept it or use it up, and the owner's command puts an ordinary one in its place, which sends the job once`, { timeout: 60_000 }, async t => {
  const f = anchored ? (await barrierOnly(t, 'ag52')).f : await withoutAnchoring(t, 'ag52'); await permitAhead(f, 600_000); const g = await f.open(anchored ? {} : { anchoring: undefined }), early = await run(g), ahead = readFileSync(permitFile(f), 'utf8');
  neverNotSent(early); assert.equal(early.reason, 'RECOVERY_PERMIT_INVALID', JSON.stringify(early)); assert.equal(f.countCalls(), 0); assert.ok(JSON.parse(ahead).expiresAt > Date.now() + 15 * 60_000);
  await asksFirst(f); assert.equal(readFileSync(permitFile(f), 'utf8'), ahead);
  await permit(f, 'RECOVERY_PERMIT_RENEWED'); assert.ok(JSON.parse(readFileSync(permitFile(f), 'utf8')).expiresAt <= Date.now() + 15 * 60_000, 'an ordinary permit');
  assert.equal((await run(g)).status, 'RESPONSE_RETAINED'); assert.equal(f.countCalls(), 1); assert.equal(permits(f), 0, 'it is used');
});
test('AG50 the request file is lost too: no second call, and no answer says that the job was not sent', { timeout: 60_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'ag50' }), g = await f.open(); assert.equal((await run(g)).reason, 'DELAYED'); f.persist();
  assert.equal((await sentReplyLost(f, g)).status, 'OUTCOME_UNKNOWN'); loseSending(f); rmSync(f.requestPath());
  for (const one of await answers(g)) { neverNotSent(one); assert.equal(one.status, 'OUTCOME_UNKNOWN', JSON.stringify(one)); } assert.equal(f.countCalls(), 1);
});
test('AG51 a second gateway of this process runs the job while the call of the first is on its way and all its files are gone: one call', { timeout: 60_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'ag51' }), one = await f.open(), two = await f.open(), out = Promise.withResolvers(); let ended = false;
  assert.equal((await run(one)).reason, 'DELAYED'); f.persist(); writeFileSync(join(dirname(f.configFile), 'tickets.control.json'), JSON.stringify({ delay: 3000 }), { mode: 0o600 });
  setH2AwaitHook(name => { if (name === 'DISPATCH_START') { loseSending(f); out.resolve(); } });
  let first, answer, waiting; try { first = run(one).finally(() => { ended = true; }); await Promise.race([out.promise, first]); answer = await run(two); waiting = !ended; } finally { setH2AwaitHook(undefined); }
  const sent = await first; t.diagnostic(JSON.stringify([waiting, sent, answer])); assert.ok(waiting, 'SETUP: the second answered while the first still waited for its reply');
  assert.equal(f.countCalls(), 1, 'one call, not two'); neverNotSent(answer);
});
test('AG47 sent, all files lost, and the owner gives a permit after that: exactly one more call; then what this process knows counts again', { timeout: 60_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'ag47' }), g = await f.open(); assert.equal((await run(g)).reason, 'DELAYED'); f.persist();
  assert.equal((await sentReplyLost(f, g)).status, 'OUTCOME_UNKNOWN'); loseSending(f); assert.equal((await run(g)).reason, 'RECOVERY_PERMIT_REQUIRED'); assert.equal(f.countCalls(), 1);
  await permit(f); assert.equal((await sentReplyLost(f, g)).status, 'OUTCOME_UNKNOWN'); assert.equal(f.countCalls(), 2, 'the permit sends it once more');
  loseSending(f); const again = await run(g); assert.equal(f.countCalls(), 2, 'and not a third time'); assert.deepEqual([again.status, again.reason], ['OUTCOME_UNKNOWN', 'RECOVERY_PERMIT_REQUIRED'], JSON.stringify(again));
});
test('AG48 while one gateway of this process waits for a report, another one sends the job and all files are lost: the first does not send it when the report comes', { timeout: 60_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'ag48' }), one = await f.open(), two = await f.open(); assert.equal((await run(one)).reason, 'DELAYED'); let begun = false, sent;
  setH2AwaitHook(name => {
    if (name === 'DISPATCH_START') { writeFileSync(f.paths().report, 'in the way', { mode: 0o600 }); return; }
    if (name === 'gateway/await-018' && !begun) { begun = true; return (async () => { f.persist(); sent = await run(two); loseSending(f); })(); }
  });
  let answer; try { answer = await run(one); } finally { setH2AwaitHook(undefined); }
  t.diagnostic(JSON.stringify([sent, answer])); assert.equal(sent.status, 'OUTCOME_UNKNOWN'); assert.equal(f.countCalls(), 1, 'one call, not two'); neverNotSent(answer);
});
test('AG53 sent, all files lost, and an older copy of the folder brings back an unused permit from before the send: the owner says yes, and the job goes out exactly once more', { timeout: 60_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'ag53' }), first = await f.open(); assert.equal((await run(first)).reason, 'DELAYED'); await first.close();
  await permit(f); const kept = permitFile(f), copy = join(f.directory, 'permit-copy.json'), old = readFileSync(kept, 'utf8'); copyFileSync(kept, copy); f.persist(); const g = await f.open();
  assert.equal((await sentReplyLost(f, g)).status, 'OUTCOME_UNKNOWN'); assert.equal(f.countCalls(), 1); loseSending(f); copyFileSync(copy, kept); chmodSync(kept, 0o600);
  assert.equal((await run(g)).reason, 'RECOVERY_PERMIT_INVALID'); assert.equal(f.countCalls(), 1);
  const said = await command(f, { allowPossibleSecondSend: true }); assert.equal(said.status, 'RECOVERY_PERMIT_RENEWED'); assert.match(said.notice, /may send it once, within 15 minutes/);
  assert.ok(JSON.parse(readFileSync(kept, 'utf8')).expiresAt > JSON.parse(old).expiresAt, 'the permit has the present time');
  assert.equal((await sentReplyLost(f, g)).status, 'OUTCOME_UNKNOWN'); assert.equal(f.countCalls(), 2, 'the permit sends it once more');
  loseSending(f); const again = await run(g); assert.equal(f.countCalls(), 2, 'and not a third time'); neverNotSent(again); assert.equal(again.reason, 'RECOVERY_PERMIT_REQUIRED', JSON.stringify(again));
});
test('AG54 the same, and the owner runs the command without the option: it asks first, the old permit keeps its time, and the gateway still refuses it', { timeout: 60_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'ag54' }), first = await f.open(); assert.equal((await run(first)).reason, 'DELAYED'); await first.close();
  await permit(f); const kept = permitFile(f), copy = join(f.directory, 'permit-copy.json'), old = readFileSync(kept, 'utf8'); copyFileSync(kept, copy); f.persist(); const g = await f.open();
  assert.equal((await sentReplyLost(f, g)).status, 'OUTCOME_UNKNOWN'); loseSending(f); copyFileSync(copy, kept); chmodSync(kept, 0o600);
  const asked = await command(f).then(answer => answer, error => error), after = await run(g); t.diagnostic(JSON.stringify([asked.code, asked.status, after.reason]));
  assert.equal(f.countCalls(), 1, 'one call, not two'); neverNotSent(after); assert.equal(after.reason, 'RECOVERY_PERMIT_INVALID', JSON.stringify(after));
  assert.equal(readFileSync(kept, 'utf8'), old); assert.equal(asked.code, 'OUTCOME_UNKNOWN'); assert.match(asked.detail, /may already have been sent/);
});
test('AG55 the owner renews the permit while a run waits, and the clock is stepped back just before the call: that permit is no permission for a second call', { timeout: 60_000 }, async t => {
  const f = await withoutAnchoring(t, 'ag55'); await permit(f); const kept = permitFile(f), copy = join(f.directory, 'permit-copy.json'), old = readFileSync(kept, 'utf8'), g = await f.open({ anchoring: undefined, local: { ...f.local, now: () => Date.now() } });
  const now = Date.now, { attempt, report } = f.paths(); let renewed = false, stepped = false, sent;
  setH2AwaitHook(name => {
    if (name === 'DISPATCH_START') { Date.now = now; writeFileSync(report, 'in the way', { mode: 0o600 }); return; }
    if (name === 'gateway/await-013' && !renewed) { renewed = true; return (async () => {
      await permit(f, 'RECOVERY_PERMIT_RENEWED'); copyFileSync(kept, copy);
      Date.now = () => { if (!existsSync(attempt)) return now(); stepped = true; return now() - 5_000; };
    })(); }
  });
  try { sent = await run(g); } finally { Date.now = now; setH2AwaitHook(undefined); }
  t.diagnostic(JSON.stringify([renewed, stepped, sent.status, sent.reason])); assert.ok(renewed && stepped, 'SETUP: the permit was renewed during the run, and the clock was behind at the call');
  assert.notEqual(readFileSync(copy, 'utf8'), old); assert.equal(sent.status, 'OUTCOME_UNKNOWN'); assert.equal(f.countCalls(), 1); loseSending(f); copyFileSync(copy, kept); chmodSync(kept, 0o600);
  const again = await run(g); assert.equal(f.countCalls(), 1, 'one call, not two'); neverNotSent(again); assert.equal(again.reason, 'RECOVERY_PERMIT_INVALID', JSON.stringify(again));
});
test('AG56 the owner gives a permit while a run waits for its report, on a machine whose clock is ahead; the run sends without it and all files of the sending are lost: that permit is no permission for a second call', { timeout: 60_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'ag56' }), g = await f.open(); assert.equal((await run(g)).reason, 'DELAYED'); let given = false, sent;
  setH2AwaitHook(name => {
    if (name === 'DISPATCH_START') { writeFileSync(f.paths().report, 'in the way', { mode: 0o600 }); return; }
    if (name === 'gateway/await-018' && !given) { given = true; return (async () => { await permitAhead(f, 3_000); f.persist(); })(); }
  });
  try { sent = await run(g); } finally { setH2AwaitHook(undefined); }
  assert.ok(given); assert.equal(sent.status, 'OUTCOME_UNKNOWN', JSON.stringify(sent)); assert.equal(f.countCalls(), 1); assert.equal(permits(f), 1, 'SETUP: the run sent without the permit, which is still there');
  loseSending(f); await until(JSON.parse(readFileSync(permitFile(f), 'utf8')).expiresAt - 15 * 60_000); // the clock is past its time, which is after the send
  const again = await run(g); assert.equal(f.countCalls(), 1, 'one call, not two'); neverNotSent(again); assert.equal(again.reason, 'RECOVERY_PERMIT_INVALID', JSON.stringify(again));
});
test('AG57 sent, all files lost, and the owner gives a permit while a run is under way that ends without sending: the next run uses it, exactly one more call', { timeout: 60_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'ag57' }), g = await f.open(); assert.equal((await run(g)).reason, 'DELAYED'); f.persist();
  assert.equal((await sentReplyLost(f, g)).status, 'OUTCOME_UNKNOWN'); loseSending(f); let given = false, meanwhile;
  setH2AwaitHook(name => { if (name === 'gateway/await-013' && !given) { given = true; return permit(f); } });
  try { meanwhile = await run(g); } finally { setH2AwaitHook(undefined); }
  assert.ok(given); neverNotSent(meanwhile); assert.equal(f.countCalls(), 1, 'SETUP: that run sent nothing'); assert.equal(permits(f), 1);
  const next = await run(g); assert.equal(next.status, 'RESPONSE_RETAINED', JSON.stringify(next)); assert.equal(f.countCalls(), 2, 'one more call'); assert.equal(permits(f), 0, 'the permit is used');
});
test('AG58 without anchoring, the call is on its way and the file of the attempt is gone: status does not say that it was not sent', { timeout: 60_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'ag58' }), g = await f.open({ anchoring: undefined }), out = Promise.withResolvers(); let ended = false, answer, waiting;
  writeFileSync(join(dirname(f.configFile), 'tickets.control.json'), JSON.stringify({ delay: 2000 }), { mode: 0o600 });
  setH2AwaitHook(name => { if (name === 'DISPATCH_START') { rmSync(f.paths().attempt); setImmediate(out.resolve); } });
  let first; try { first = run(g).finally(() => { ended = true; }); await Promise.race([out.promise, first]); answer = g.status('create_incident_ticket'); waiting = !ended; } finally { setH2AwaitHook(undefined); }
  await first; assert.ok(waiting, 'SETUP: the call was still on its way'); assert.equal(f.countCalls(), 1);
  neverNotSent(answer); assert.deepEqual([answer.status, answer.mayHaveCommitted], ['OUTCOME_UNKNOWN', true], JSON.stringify(answer));
});
for (const anchored of [false, true]) test(`AG59 ${anchored ? 'with live anchoring' : 'without anchoring'}, a run begins before the job is admitted, another gateway of this process then sends it and all files are lost, and the first run is refused: its answer does not say that the job was not sent`, { timeout: 60_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'ag59' }), overrides = anchored ? {} : { anchoring: undefined }, one = await f.open(overrides), two = await f.open(overrides); let begun = false, over = false, threw = 0, sent, answer;
  setH2AwaitHook(name => {
    if (name === 'DISPATCH_START') { writeFileSync(f.paths().report, 'in the way', { mode: 0o600 }); return; }
    if (name === 'gateway/await-012' && !begun) { begun = true; return (async () => { if (anchored) { assert.equal((await run(two)).reason, 'DELAYED'); f.persist(); } sent = await run(two); loseSending(f); over = true; })(); }
  });
  const assertCurrent = () => { if (over) { threw++; throw new GatewayError('ACCESS_NOT_CURRENT'); } };
  try { answer = await one.run('create_incident_ticket', relayTitle, { assertCurrent }); } finally { setH2AwaitHook(undefined); }
  t.diagnostic(JSON.stringify([sent, answer])); assert.equal(sent.status, 'OUTCOME_UNKNOWN'); assert.equal(f.countCalls(), 1); assert.ok(threw > 0, 'SETUP: the first run was refused');
  neverNotSent(answer); assert.equal(answer.mayHaveCommitted ?? answer.status === 'OUTCOME_UNKNOWN', true, JSON.stringify(answer));
});
for (const how of ['its time lies ahead of the clock', 'it is from before the send']) test(`AG60 without anchoring, an unused permit that a run refuses, because ${how}: status does not call it a permit for one more send`, { timeout: 60_000 }, async t => {
  const f = await withoutAnchoring(t, 'ag60'), ahead = how.startsWith('its time'); await permitAhead(f, ahead ? 600_000 : 0); const g = await f.open({ anchoring: undefined });
  if (!ahead) { const kept = permitFile(f), copy = join(f.directory, 'permit-copy.json'); copyFileSync(kept, copy); assert.equal((await sentReplyLost(f, g)).status, 'OUTCOME_UNKNOWN'); loseSending(f); copyFileSync(copy, kept); chmodSync(kept, 0o600); }
  const calls = f.countCalls(), shown = g.status('create_incident_ticket'), answer = await run(g); t.diagnostic(JSON.stringify([shown, answer])); assert.equal(f.countCalls(), calls);
  for (const one of [shown, answer]) { neverNotSent(one); assert.deepEqual([one.status, one.reason], ['OUTCOME_UNKNOWN', 'RECOVERY_PERMIT_INVALID'], JSON.stringify(one)); }
});
for (const [why, spoil, options] of [
  ['its time is over', () => {}, f => ({ local: { ...f.local, now: () => Date.now() + 16 * 60_000 } })],
  ['the history has moved on', f => f.owner.grant({ id: 'grant:ag66', to: 'worker', actions: ['read-document'], resources: ['document:incident'], expiresAt: Date.now() + 3_600_000 }), () => ({})],
  ['it can\'t be read', f => writeFileSync(permitFile(f), 'unreadable'), () => ({})],
]) test(`AG66 with live anchoring, an unused permit that a run refuses, because ${why}: status says so too, and names the command that renews it`, { timeout: 60_000 }, async t => {
  const { f } = await barrierOnly(t, 'ag66'); await permit(f); const fits = await f.open(), ready = fits.status('create_incident_ticket'); await fits.close();
  assert.deepEqual([ready.reason, ready.mayHaveCommitted], ['DELAYED', true], 'a permit that fits: ' + JSON.stringify(ready));
  await spoil(f); const g = await f.open(options(f)), shown = g.status('create_incident_ticket'), answer = await run(g); t.diagnostic(JSON.stringify([shown, answer])); assert.equal(f.countCalls(), 0);
  for (const one of [shown, answer]) { neverNotSent(one); assert.deepEqual([one.status, one.reason, one.mayHaveCommitted], ['OUTCOME_UNKNOWN', 'RECOVERY_PERMIT_INVALID', true], JSON.stringify(one)); assert.match(one.notice, /reconcile-fenced/); }
});
test('AG68 sent while the gateway\'s clock was twenty minutes ahead, all files lost, and the clock set right: this gateway refuses a new permit, and one that was started again takes it', { timeout: 60_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'ag68' }), first = await f.open(); assert.equal((await run(first)).reason, 'DELAYED'); await first.close(); f.persist(); let ahead = 0;
  const g = await f.open({ local: { ...f.local, now: () => Date.now() + ahead } }); ahead = 20 * 60_000; const sent = await sentReplyLost(f, g); ahead = 0;
  assert.equal(sent.status, 'OUTCOME_UNKNOWN', JSON.stringify(sent)); assert.equal(f.countCalls(), 1); loseSending(f); await permit(f);
  const refused = await run(g); neverNotSent(refused); assert.equal(refused.reason, 'RECOVERY_PERMIT_INVALID', JSON.stringify(refused)); assert.equal(f.countCalls(), 1); await g.close();
  const again = await f.open({}, inAnotherProcess); assert.equal((await run(again)).status, 'RESPONSE_RETAINED'); assert.equal(f.countCalls(), 2, 'one more call, on the new permission');
});
test('AG71 the limit that the guide names: a job that only waited is sent without the permit that lies there; the attempt is lost and the gateway started again: within its time that permit sends the job once more', { timeout: 60_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'ag71' }), first = await f.open(); assert.equal((await run(first)).reason, 'DELAYED'); await first.close(); await permit(f); f.persist();
  const g = await f.open(); assert.equal((await sentReplyLost(f, g)).status, 'OUTCOME_UNKNOWN'); assert.equal(f.countCalls(), 1); assert.equal(permits(f), 1, 'the run did not need the permit, and it is still there');
  await g.close(); for (const path of Object.values(f.paths()).filter(path => /\.(attempt|report)\.json$/.test(path))) rmSync(path);
  const again = await f.open({}, inAnotherProcess); assert.equal((await run(again)).status, 'RESPONSE_RETAINED'); assert.equal(f.countCalls(), 2, 'so nobody may start the gateway again before the look at the provider');
});
test('AG68 the same with the clock three seconds ahead: nothing but waiting helps too, and then a new permit sends the job once more', { timeout: 60_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'ag68w' }), first = await f.open(); assert.equal((await run(first)).reason, 'DELAYED'); await first.close(); f.persist(); let ahead = 0;
  const g = await f.open({ local: { ...f.local, now: () => Date.now() + ahead } }); ahead = 3_000; const sent = await sentReplyLost(f, g), passed = Date.now() + ahead; ahead = 0;
  assert.equal(sent.status, 'OUTCOME_UNKNOWN', JSON.stringify(sent)); assert.equal(f.countCalls(), 1); loseSending(f); await until(passed + 100);
  await permit(f); assert.equal((await run(g)).status, 'RESPONSE_RETAINED'); assert.equal(f.countCalls(), 2, 'one more call, on the new permission');
});
// The rows above whose sender is another process, once more with a sender in this process: what it knows and what the files show do not get in each other's way.
for (const [what, prepare] of [
  ...[false, true].map(relay => [`sent ${relay ? 'with' : 'without'} a relay, and the attempt and the reply are gone`, async t => {
    const f = await relayStorageFixture(t, { label: 'ag61' }), overrides = relay ? { relay: { expiresAfterMs: 60_000 } } : {};
    if (relay) { const operator = await f.installOperator(); await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'ag61' }); }
    const g = await f.open(overrides); assert.equal((await run(g)).reason, 'DELAYED'); f.persist(); assert.equal((await run(g)).status, 'RESPONSE_RETAINED');
    for (const path of [f.paths().attempt, f.paths().report]) renameSync(path, path + '.away'); return { f, g };
  }]),
  ...['a barrier record', 'a used permit', 'an unused permit', 'a kept reply', 'the attempt'].map(left => [`the history was put back to before the admission, and ${left} is still there`, async t => { const f = await historyPutBack(t, 'ag61', left, createGateway); return { f, g: await f.open() }; }]),
  ...[false, true].map(anchored => [`sent without anchoring and its files are gone, then a gateway ${anchored ? 'with live anchoring' : 'without anchoring'}`, async t => { const f = await sentWithoutAnchoring(t, 'ag61', createGateway); return { f, g: await f.open(anchored ? {} : { anchoring: undefined }) }; }]),
  ...[true, false].map(anchored => [`sent ${anchored ? 'with' : 'without'} live anchoring, its files are gone, and the relay is turned on afterwards`, t => lateEntry(t, 'ag61', { anchored, by: createGateway })]),
]) test(`AG61 in one process, ${what}: no answer says that it was not sent, and there is no second call`, { timeout: 60_000 }, async t => {
  const { f, g } = await prepare(t); if (f.state().intentAdmissions.has(f.operationId)) try { f.persist(); } catch { /* the report is there */ }
  const before = f.historyBytes(), all = await answers(g); t.diagnostic(JSON.stringify(all.map(a => [a.status, a.reason])));
  for (const one of all) { neverNotSent(one); assert.ok(['OUTCOME_UNKNOWN', 'RECONCILIATION_ONLY'].includes(one.status), JSON.stringify(one)); }
  assert.equal(f.countCalls(), 1, 'one call, not two'); assert.deepEqual(f.historyBytes(), before, 'nothing is signed');
});
test('AG62 in one process, sent without anchoring and its files are gone: a permit that the owner gives after that sends it exactly once more', { timeout: 60_000 }, async t => {
  const f = await sentWithoutAnchoring(t, 'ag62', createGateway); await permit(f); const g = await f.open({ anchoring: undefined });
  assert.match(g.status('create_incident_ticket').notice, /The next run of this job uses the permit/);
  assert.equal((await run(g)).status, 'RESPONSE_RETAINED'); assert.equal(f.countCalls(), 2); neverNotSent(await run(g)); assert.equal(f.countCalls(), 2, 'and not a third time');
});
const otherSpelling = path => join(dirname(path), basename(path).toUpperCase() === basename(path) ? basename(path).toLowerCase() : basename(path).toUpperCase());
test('AG63 the folder under another spelling of its name: the gateway does not take it, so the job goes out once', { timeout: 60_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'ag63' }), other = otherSpelling(f.config.storage); if (!existsSync(other)) return t.skip('this file system tells the case of letters apart');
  const g = await f.open(); assert.equal((await run(g)).reason, 'DELAYED'); f.persist(); assert.equal((await sentReplyLost(f, g)).status, 'OUTCOME_UNKNOWN'); loseSending(f);
  const said = await (async () => run(await f.open({ storage: other })))().then(answer => answer, error => error); t.diagnostic(JSON.stringify([said.code, said.status, said.reason, said.message]));
  assert.equal(said.code ?? said.reason, 'STORAGE_UNAVAILABLE'); assert.equal(f.countCalls(), 1, 'one call, not two');
});
