// What the relay's list says about a job whose wait has not ended: with a trace of an earlier send, or when it can't look, it says that the
// job may already have been sent, and its next step begins at the service. T0 to T3 are the Builder's rows.
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict'; import { readFileSync, readdirSync, rmSync, existsSync, writeFileSync } from 'node:fs'; import { basename, dirname, join } from 'node:path';
import { IronTrellisError, openHistoryStore } from '@ramex-labs/irontrellis'; import { relayCodeMessage, relayQueueRow } from '@ramex-labs/irontrellis/adapter';
import { appendBarrier, liveAttempt } from '../dist/dispatch-files.js';
import { reconcileFencedAdmission, relayCancel, relayHold, relayQueue, relayReschedule } from '../dist/operations.js';
import { setH2AwaitHook } from '../../core/test/support/seams-live.mjs';
import { buildRelayQueue } from '../dist/relay-queue.js';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';
const { createGateway: inAnotherProcess } = await import('../dist/gateway.js?another-process');
const run = g => g.run('create_incident_ticket', relayTitle), over = { relay: { expiresAfterMs: 60_000 } };
const context = f => { const a = f.state().intentAdmissions.get(f.operationId); return { operationId: f.operationId, admissionHead: a.admissionHead }; };
const row = async (f, location = { configFile: f.configFile }) => (await relayQueue(location, { operation: f.operationId })).rows[0];
const show = (t, r) => t.diagnostic(JSON.stringify([r.status, r.reasonCode, r.reason, r.nextStep, r.attemptPresent, r.remedies.map(x => x.name)]));
async function start(t, label, { expiresAfterMs = 60_000, registered = true, create, fixture = {} } = {}) {
  const f = await relayStorageFixture(t, { label, ...fixture }), operator = await f.installOperator(), policy = () => f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: label });
  if (registered) await policy(); const g = await f.open(registered ? { relay: { expiresAfterMs } } : {}, create); assert.equal((await run(g)).reason, 'DELAYED'); if (!registered) await policy(); return { f, g, operator };
}
function barrier(f) { const { claimedReport: r, reportDigest } = f.persist(), store = openHistoryStore(f.local.historyFile);
  try { store.withExclusiveWriter(() => appendBarrier(f.config.storage, { ...context(f), resumed: false }, { statementDigest: r.statement.digest, statementHead: r.statement.head, profileId: r.profileId, chainId: r.chainId, label: r.finality.label, mode: r.finality.mode, reportDigest }, undefined, liveAttempt(f.config.storage))); } finally { store.close(); } }
const claims = /has not been sent|nothing (has been|was) sent|not sent/i, NO_RECORD = 'This machine has no record that it was sent.', MAYBE_SENT = 'It may already have been sent.';
/** The text for a job that may have been sent. An agent may read it: it names the owner's command, not its two options. */
function mayHaveBeenSent(r) {
  assert.ok(r.reason.includes(MAYBE_SENT), r.reason); assert.ok(!r.reason.includes(NO_RECORD), r.reason); assert.doesNotMatch(r.reason, claims);
  assert.match(r.nextStep, /^Check with the service /); assert.match(r.nextStep, /reconcile-fenced/);
  assert.doesNotMatch(r.nextStep, /no action needed|run the call again|allow-possible|provider-shows/i);
}
test('T0 control: only waited, no trace: the queue says that this machine has no record of a send', { timeout: 60_000 }, async t => { const { f } = await start(t, 't0'); const r = await row(f); show(t, r); assert.ok(r.reason.includes(NO_RECORD), r.reason); assert.doesNotMatch(r.reason, claims); });
test('T1 PENDING with a barrier record and no attempt: the queue does not say that nothing was sent', { timeout: 60_000 }, async t => { const { f, g } = await start(t, 't1'); await g.close(); barrier(f); const r = await row(f); show(t, r); assert.equal(r.reasonCode, 'WAITING_ANCHOR'); mayHaveBeenSent(r); });
test('T2 ANCHORED with a barrier record and no attempt: the queue does not say that it was not sent', { timeout: 60_000 }, async t => { const { f, g } = await start(t, 't2'); await g.close(); barrier(f);
  await reconcileFencedAdmission({ configFile: f.configFile, operationId: f.operationId, allowPossibleSecondSend: true }); const h = await f.open(over), a = await run(h); t.diagnostic(JSON.stringify(a)); await h.close(); const r = await row(f); show(t, r); assert.equal(r.status, 'ANCHORED'); mayHaveBeenSent(r); });
test('T3 really sent, then the attempt file is lost: the queue does not say that it was not sent', { timeout: 60_000 }, async t => { const { f, g } = await start(t, 't3'); f.persist(); const a = await run(g); assert.equal(a.status, 'RESPONSE_RETAINED'); assert.equal(f.countCalls(), 1); await g.close();
  const w = await row(f); show(t, w); assert.ok(existsSync(f.paths().attempt)); rmSync(f.paths().attempt); const r = await row(f); show(t, r); assert.doesNotMatch(r.reason, claims); });
for (const code of ['HELD', 'DEADLINE_PASSED', 'WAIT_NOT_REGISTERED']) for (const trace of [false, true])
  test(`T4 ${code} ${trace ? 'with a barrier record and no attempt: the queue says that it may already have been sent' : 'without a trace: the queue says that this machine has no record of a send'}`, { timeout: 60_000 }, async t => {
    const { f, g, operator } = await start(t, 't4', { expiresAfterMs: code === 'DEADLINE_PASSED' ? 1_000 : 60_000, registered: code !== 'WAIT_NOT_REGISTERED' }); await g.close();
    if (code === 'HELD') assert.equal((await relayHold({ configFile: f.configFile, operationId: f.operationId, commandId: 't4-hold', operatorSession: operator.session, operatorKey: operator.keyFile, reason: 't4' })).status, 'RECORDED');
    if (code === 'DEADLINE_PASSED') await new Promise(resolve => setTimeout(resolve, Math.max(0, f.state().relays.get(f.operationId).expiresAt - Date.now()) + 50));
    if (trace) barrier(f); const r = await row(f); show(t, r); assert.equal(r.reasonCode, code);
    if (trace) mayHaveBeenSent(r); else { assert.ok(r.reason.includes(NO_RECORD), r.reason); assert.doesNotMatch(r.reason, claims); }
  });
test('T5 a view without the attempt folder can not look: the queue says that it may already have been sent', { timeout: 60_000 }, async t => { const { f, g } = await start(t, 't5'); await g.close(); const r = await row(f, { historyFile: f.local.historyFile }); show(t, r); assert.equal(r.reasonCode, 'WAITING_ANCHOR'); mayHaveBeenSent(r); });
for (const same of [true, false]) test(`T6 sent, and every file of the sending is lost: the list of a gateway in ${same ? 'the same process still knows it' : 'another process has no record of it'}`, { timeout: 60_000 }, async t => {
  const { f, g } = await start(t, 't6', { create: same ? undefined : inAnotherProcess }); f.persist(); const { attempt, report } = f.paths();
  setH2AwaitHook(name => { if (name === 'DISPATCH_START') writeFileSync(report, 'in the way', { mode: 0o600 }); }); try { assert.equal((await run(g)).status, 'OUTCOME_UNKNOWN'); } finally { setH2AwaitHook(undefined); }
  assert.equal(f.countCalls(), 1); await g.close(); for (const path of [attempt, report, join(f.config.storage, 'barriers')]) rmSync(path, { recursive: true, force: true });
  const h = await f.open(over), r = h.relayQueue().rows.find(one => one.intentId === f.operationId); show(t, r); assert.equal(r.reasonCode, 'ANCHORED_NOT_STARTED');
  if (same) mayHaveBeenSent(r); else assert.ok(r.reason.includes(NO_RECORD), r.reason); // the named gap: after a restart no file tells it
});
for (const status of ['EXPIRED', 'CANCELLED']) test(`T7 a wait that ended as ${status}: evidence of a send that is in the history counts also when the folder shows none`, { timeout: 60_000 }, async t => {
  const { f, g } = await start(t, 't7'); await g.close(); const record = f.state().relays.get(f.operationId);
  const text = dispatchEvidence => { const r = relayQueueRow({ relay: { ...record, status, storageRecovered: false, dispatchEvidence, termsCommitment: null }, policy: null, now: Date.now(), storageState: 'CURRENT', attemptPresent: false, sendTrace: false }); show(t, r); return r.reason; };
  assert.ok(text(false).includes(NO_RECORD)); const said = text(true); assert.ok(said.includes(MAYBE_SENT), said); assert.ok(!said.includes(NO_RECORD), said);
});
test('T8 sent while anchoring was off, every file of the sending lost, then the relay is turned on and its wait ends: a run in the same process does not say that there is no record of a send', { timeout: 60_000 }, async t => {
  const { f, g } = await start(t, 't8', { registered: false }), { attempt, report } = f.paths(); await g.close();
  assert.equal((await reconcileFencedAdmission({ configFile: f.configFile, operationId: f.operationId, allowPossibleSecondSend: true })).status, 'RECOVERY_PERMIT_ISSUED');
  const sender = await f.open({ anchoring: undefined }); setH2AwaitHook(name => { if (name === 'DISPATCH_START') writeFileSync(report, 'in the way', { mode: 0o600 }); });
  try { assert.equal((await run(sender)).status, 'OUTCOME_UNKNOWN'); } finally { setH2AwaitHook(undefined); } assert.equal(f.countCalls(), 1); await sender.close(); rmSync(attempt); rmSync(report);
  for (const name of readdirSync(f.config.storage)) if (/\.recovery-(permit|used)\.json$/.test(name)) rmSync(join(f.config.storage, name));
  const h = await f.open({ relay: { expiresAfterMs: 1_000 } }), first = await run(h), entry = f.state().relays.get(f.operationId); await new Promise(resolve => setTimeout(resolve, Math.max(0, (entry?.expiresAt ?? 0) - Date.now()) + 50));
  const last = await run(h); t.diagnostic(JSON.stringify([first, last])); assert.equal(last.dispatchPerformed === true, false);
  for (const one of [first, last]) assert.ok(!JSON.stringify(one).includes(NO_RECORD), JSON.stringify(one));
  // When this process refuses to go on before it asks the relay, there is no relay text at all. That is right too.
  if (last.reason === 'ANCHOR_EXPIRED') assert.ok(last.message.includes(MAYBE_SENT), last.message); assert.equal(f.countCalls(), 1);
});
for (const [how, relayOn] of [['HELD', true], ['CANCELLED', true], ['CANCELLED', false]])
test(`T9 a barrier record, the owner's permit, and the entry is ${how}: a run of a gateway ${relayOn ? 'with the relay' : 'without the relay, at its last look before the call,'} says that the call may already have been sent`, { timeout: 60_000 }, async t => {
  const { f, g, operator } = await start(t, 't9'); await g.close(); const command = how === 'HELD' ? relayHold : relayCancel;
  assert.equal((await command({ configFile: f.configFile, operationId: f.operationId, commandId: 't9', operatorSession: operator.session, operatorKey: operator.keyFile, reason: 't9' })).status, 'RECORDED'); barrier(f);
  assert.equal((await reconcileFencedAdmission({ configFile: f.configFile, operationId: f.operationId, allowPossibleSecondSend: true })).status, 'RECOVERY_PERMIT_ISSUED');
  const h = await f.open(relayOn ? over : {}), answer = await run(h); t.diagnostic(JSON.stringify(answer)); await h.close();
  assert.deepEqual([answer.status, answer.reason], ['OUTCOME_UNKNOWN', 'RELAY_' + how]); assert.equal(f.countCalls(), 0);
  assert.ok(answer.message.includes(MAYBE_SENT), answer.message); assert.ok(!answer.message.includes(NO_RECORD), answer.message); assert.match(answer.nextStep, /^Check with the service /);
});
for (const [code, error] of [['COMMITTED_WITH_FINDING', () => new IronTrellisError('COMMITTED_WITH_FINDING', true, 'a later step found something', { committed: true, eventId: 'event:t10', position: 7, step: 'the witness delivery', finding: { code: 'UNKNOWN' } })],
  ['WRITE_UNCONFIRMED', () => new IronTrellisError('WRITE_UNCONFIRMED', true, 'the write could not be confirmed')]])
test(`T10 a barrier record, the owner's permit, and the write of the anchor ends as ${code}: the answer speaks of this run only, beside an unknown outcome`, { timeout: 60_000 }, async t => {
  const { f, g } = await start(t, 't10'); await g.close(); barrier(f);
  assert.equal((await reconcileFencedAdmission({ configFile: f.configFile, operationId: f.operationId, allowPossibleSecondSend: true })).status, 'RECOVERY_PERMIT_ISSUED');
  const h = await f.open(over); let answer, met = 0; setH2AwaitHook(name => { if (name === 'gateway/relay-await-003') { met++; throw error(); } }); try { answer = await run(h); } finally { setH2AwaitHook(undefined); }
  t.diagnostic(JSON.stringify(answer)); assert.equal(met, 1); assert.deepEqual([answer.status, answer.reason], ['OUTCOME_UNKNOWN', code]); assert.equal(f.countCalls(), 0);
  assert.match(answer.message, /This run dispatched nothing\./); assert.doesNotMatch(answer.message, /Nothing was dispatched/); assert.doesNotMatch(answer.message, claims);
});
/** The call reached the service, every file of the sending is lost, and the gateway was started again: the sender is another copy of the module. */
async function sentAndForgotten(t, label, fixture) {
  const { f, g, operator } = await start(t, label, { create: inAnotherProcess, fixture }); f.persist(); const { attempt, report } = f.paths();
  setH2AwaitHook(name => { if (name === 'DISPATCH_START') writeFileSync(report, 'in the way', { mode: 0o600 }); }); try { assert.equal((await run(g)).status, 'OUTCOME_UNKNOWN'); } finally { setH2AwaitHook(undefined); }
  assert.equal(f.countCalls(), 1); await g.close(); for (const path of [attempt, report, join(f.config.storage, 'barriers')]) rmSync(path, { recursive: true, force: true }); return { f, operator };
}
test('T11 the call is at the service, its files are lost, and the gateway was started again: after relay-cancel no run sends it, with the relay or without', { timeout: 60_000 }, async t => {
  const { f, operator } = await sentAndForgotten(t, 't11');
  const done = await relayCancel({ configFile: f.configFile, operationId: f.operationId, commandId: 't11', operatorSession: operator.session, operatorKey: operator.keyFile, reason: 't11' }); assert.equal(done.status, 'RECORDED', JSON.stringify(done));
  for (const overrides of [over, {}]) for (let i = 0; i < 2; i++) { const h = await f.open(overrides), answer = await run(h); t.diagnostic(JSON.stringify(answer)); await h.close(); assert.equal(answer.reason, 'RELAY_CANCELLED'); assert.equal(f.countCalls(), 1, 'no second call'); }
});
for (const relayOn of [true, false]) test(`T11 control, the limit that the guide names: without relay-cancel a run ${relayOn ? 'with the relay' : 'without the relay'} sends it again, so nobody may run it`, { timeout: 60_000 }, async t => {
  const { f } = await sentAndForgotten(t, 't11c'), h = await f.open(relayOn ? over : {}), answer = await run(h); t.diagnostic(JSON.stringify(answer)); await h.close(); assert.equal(f.countCalls(), 2);
});
for (const sideFiles of [false, true]) test(`T12 the call is at the service, its files are lost, relay-cancel is recorded, and a copy of the history from before it is put back ${sideFiles ? 'with its side files: the limit that the guide names, a run sends the job again' : 'alone: the gateway notices it and sends nothing'}`, { timeout: 60_000 }, async t => {
  const { f, operator } = await sentAndForgotten(t, 't12', { expectedStickyRollbackClose: true }), folder = dirname(f.local.historyFile), base = basename(f.local.historyFile);
  const names = () => readdirSync(folder, { withFileTypes: true }).filter(one => one.isFile() && (sideFiles ? one.name.startsWith(base) && !one.name.includes('lock') : one.name === base)).map(one => one.name);
  const older = new Map(names().map(name => [name, readFileSync(join(folder, name))]));
  assert.equal((await relayCancel({ configFile: f.configFile, operationId: f.operationId, commandId: 't12', operatorSession: operator.session, operatorKey: operator.keyFile, reason: 't12' })).status, 'RECORDED');
  for (const name of names()) if (!older.has(name)) rmSync(join(folder, name)); for (const [name, bytes] of older) writeFileSync(join(folder, name), bytes, { mode: 0o600 });
  let answer; try { const h = await f.open(over); try { answer = await run(h); } finally { await h.close(); } } catch (error) { answer = { refused: error.code, reason: error.reason ?? error.detail?.reason }; }
  t.diagnostic(JSON.stringify([[...older.keys()].map(name => name.slice(base.length)), answer])); assert.equal(f.countCalls(), sideFiles ? 2 : 1, JSON.stringify(answer));
});
test('T11 the deadline has passed: the list says until when it can be moved, and a call of another job then closes this one for good', { timeout: 60_000 }, async t => {
  const { f, g, operator } = await start(t, 't11', { expiresAfterMs: 1_000 });
  await new Promise(resolve => setTimeout(resolve, Math.max(0, f.state().relays.get(f.operationId).expiresAt - Date.now()) + 50));
  const before = await row(f); show(t, before); assert.equal(before.reasonCode, 'DEADLINE_PASSED'); assert.ok(before.remedies.some(x => x.name === 'reschedule'));
  assert.match(before.reason, /only until the gateway closes the call for good, at its next start or at the next call of any job; so reschedule before that/);
  t.diagnostic(JSON.stringify(await g.run('read_incident', { document: 'incident' })));
  const after = await row(f); show(t, after); assert.deepEqual([after.status, after.reasonCode, after.remedies], ['EXPIRED', 'ANCHOR_EXPIRED', []]);
  await g.close(); // the operator's command needs the host lease
  const late = await relayReschedule({ configFile: f.configFile, operationId: f.operationId, commandId: 't11', operatorSession: operator.session, operatorKey: operator.keyFile, expiresAt: Date.now() + 60_000 }); assert.deepEqual([late.status, late.reason, late.written], ['REFUSED', 'RELAY_CLOSED', false], JSON.stringify(late));
  assert.equal(f.countCalls(), 0);
});
test('T12 the storage could not be compared and there is no reason of its own: the list names a step that can be done', () => {
  const { storage } = buildRelayQueue({ now: () => 1, host: { binding: { id: '0x' + '1'.repeat(64) } }, read: () => ({ storage: null, policy: null, relays: [], admissions: [], page: [], pageNext: null, openCount: 0, overdueCount: 0, recoveredCount: 0 }) });
  assert.deepEqual([storage.state, storage.code], ['UNVERIFIED', 'STORAGE_UNAVAILABLE']); assert.doesNotMatch(storage.nextStep, /Base's|printed with it/); assert.match(storage.nextStep, /irontrellis-mcp-ops inspect --config <gateway\.json>/);
});
test('T13 a gateway without its connector session: the step names the field of gateway.json and the option of an embedding program', () => {
  for (const use of ['call', 'write', 'command']) { const { nextStep } = relayCodeMessage(use, 'RELAY_WRITER_REQUIRED'); assert.match(nextStep, /"connector" in gateway\.json/); assert.match(nextStep, /connectorSigner/); }
});
