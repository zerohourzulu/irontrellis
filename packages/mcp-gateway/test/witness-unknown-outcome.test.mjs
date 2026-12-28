// An answer of the witness that runs out in the middle of a call, and what the gateway then says about the call (candidate 9).
//
// After an error the gateway looks into the history, to see whether this job was sent before. That look needs a current answer of
// the witness too. When the answer has just run out, the look fails, and the gateway says OUTCOME_UNKNOWN / HISTORY_UNAVAILABLE,
// also when nothing was ever sent. The repair asks the witness once more before the look. "Not sent" may only be said when
// the look really happened with a current answer; without one the outcome stays unknown.
//
// An alarm that only this new question finds is named with its own code (UO6, UO7), and an answer that runs out in the middle of the
// check for an anchor report is asked for once more, or the outcome is unknown (UO8, UO9).
//
// For a job from an earlier run the missing file of the attempt is no proof (UO12), and neither is a relay entry that never became
// ANCHORED (UO13): the gateway writes one for any admitted job that has none, also for one that was sent while the relay was off (UO17).
//
// Red until the repair is there: UO1, UO6, UO7, UO8, UO12, UO13, UO17. Green before, and they must stay green: UO2 to UO5, UO9.
import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readdirSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { IronTrellisError } from '@ramex-labs/irontrellis';
import { reconcileFencedAdmission } from '../dist/operations.js';
import { call, nothingSent, onlyTheWitnessKnows, requiredWitness } from './support/required-witness-call.mjs';

// The upstream process has started; the gateway checks the access once more before it goes on.
const STARTED = { after: 'gateway/await-012', inside: 'assertCurrent', ms: 1_100 };
// The first check of the access in a call.
const BEGIN = { after: 'gateway/await-023', inside: 'assertCurrent', ms: 1_100 };

test('UO1 the answer runs out after the upstream process started, nothing was ever sent: the gateway says so', { timeout: 60_000 }, async t => {
  const w = await requiredWitness(t, { label: 'unknown-not-sent', cacheMs: 0 }), history = w.f.historyBytes();
  const { result } = await call(t, w, { stall: STARTED });
  nothingSent(w, result);
  assert.deepEqual(w.f.historyBytes(), history, 'nothing was recorded');
  // The job was never admitted, so there is no job to report on: the call is refused, and the answer says that nothing was sent.
  assert.equal(result.status, 'REFUSED', JSON.stringify(result));
  assert.equal(result.reason, 'WITNESS_UNAVAILABLE', JSON.stringify(result));
  assert.equal(result.mayHaveCommitted, false, JSON.stringify(result));
  assert.equal(result.outcome, 'Nothing was dispatched.', JSON.stringify(result));
});

test('UO2 the same, and the witness no longer answers: the outcome stays unknown', { timeout: 60_000 }, async t => {
  const w = await requiredWitness(t, { label: 'unknown-witness-down', cacheMs: 0 });
  const { result } = await call(t, w, { stall: { ...STARTED, work: () => { w.witness.down = true; } } });
  w.witness.down = false;
  nothingSent(w, result);
  assert.equal(result.status, 'OUTCOME_UNKNOWN', JSON.stringify(result));
  assert.notEqual(result.dispatchPerformed, false, JSON.stringify(result));
});

/** The job was sent once: the first run waits for the anchor report, the second one has it. */
async function sent(t, label) {
  const w = await requiredWitness(t, { label, cacheMs: 0 });
  const first = await call(t, w);
  assert.equal(first.result.reason, 'DELAYED', JSON.stringify(first.result));
  w.f.persist();
  const second = await call(t, w);
  assert.equal(second.result.status, 'RESPONSE_RETAINED', JSON.stringify(second.result));
  assert.equal(w.f.countCalls(), 1);
  return w;
}
const neverNotSent = (w, result) => {
  assert.equal(w.f.countCalls(), 1, 'it is not sent a second time: ' + JSON.stringify(result));
  assert.ok(!/NOT_DISPATCHED|NOT_STARTED|NOT_ADMITTED/.test(result.status), JSON.stringify(result));
  assert.notEqual(result.dispatchPerformed, false, JSON.stringify(result));
  assert.ok(result.status === 'OUTCOME_UNKNOWN' || result.mayHaveCommitted === true, 'the answer says that it may have been sent: ' + JSON.stringify(result));
  assert.doesNotMatch(JSON.stringify(result), /[Nn]othing was (dispatched|sent)/);
};

test('UO3 the job WAS sent before, and the answer runs out in a later run: the gateway never says that it was not sent', { timeout: 60_000 }, async t => {
  const w = await sent(t, 'unknown-was-sent');
  neverNotSent(w, (await call(t, w, { stall: { ...BEGIN, inside: 'readOperation' } })).result);
});

test('UO4 the same, and the files of the attempt are gone: only the history still knows, and that is enough', { timeout: 60_000 }, async t => {
  const w = await sent(t, 'unknown-only-history'), files = [w.f.paths().attempt, w.f.paths().report];
  const back = [];
  for (const path of files) if (existsSync(path)) { renameSync(path, path + '.away'); back.push(path); }
  assert.ok(back.includes(files[0]), 'the file of the attempt was there');
  const { result } = await call(t, w, { stall: BEGIN });
  for (const path of back) renameSync(path + '.away', path);
  neverNotSent(w, result);
});

/** The operator's lines of one call. */
async function withOperatorLines(work) {
  const real = process.stderr.write, lines = [];
  process.stderr.write = function (data, ...rest) { lines.push(String(data)); rest.find(one => typeof one === 'function')?.(); return true; };
  try { return { ...await work(), lines: lines.join('') }; } finally { process.stderr.write = real; }
}
const alarmNamed = ({ result, lines }, code, stage = 'after-error') => {
  assert.equal(result.status, 'OUTCOME_UNKNOWN', JSON.stringify(result));
  assert.equal(result.reason, code, JSON.stringify(result));
  assert.match(lines, new RegExp('"stage":"' + stage + '","inner":"' + code + '"'), 'the operator reads the same code: ' + lines);
};

test('UO6 only the question after the error finds that this history was rolled back: the answer and the operator line name that', { timeout: 60_000 }, async t => {
  // An answer counts for 3 seconds. Once half of that is used the gateway asks early, and on a busy machine that is already so when the work at the
  // step ends: the early answer would name the alarm before the slow disk call, which is right but not what this row is about. So from the
  // rollback on the witness holds its answer back, and lets it go when the slow disk call begins: it is late here, not silent. Only a machine
  // that stands still for 3 seconds before that call misses the moment.
  const w = await requiredWitness(t, { label: 'unknown-rollback', cacheMs: 3_000, expectedStickyRollbackClose: true });
  let restore = () => {}, answer = () => {}, seen;
  const rolledBack = async () => { restore = await onlyTheWitnessKnows(w, f => f.owner.revoke('write')); w.witness.onRequest = () => new Promise(resolve => { answer = resolve; }); };
  const letItAnswer = () => { w.witness.onRequest = undefined; answer(); };
  try { seen = await withOperatorLines(() => call(t, w, { at: { [STARTED.after]: rolledBack }, stall: { ...STARTED, ms: 3_100, work: letItAnswer } })); } finally { letItAnswer(); }
  nothingSent(w, seen.result); alarmNamed(seen, 'ROLLBACK_DETECTED');
  const again = await call(t, w); restore();
  nothingSent(w, again.result); // the alarm stays
  assert.match(JSON.stringify(again.result), /ROLLBACK_DETECTED|HISTORY_DIVERGED/);
});

test('UO7 only the question after the error finds that the witness shows two different histories: named too', { timeout: 60_000 }, async t => {
  const w = await requiredWitness(t, { label: 'unknown-split', cacheMs: 0, expectedStickySplitViewClose: true });
  const seen = await withOperatorLines(() => call(t, w, { stall: { ...STARTED, work: () => { w.witness.splitView(); } } }));
  nothingSent(w, seen.result); alarmNamed(seen, 'WITNESS_SPLIT_VIEW');
});

// No row can bring these two about reliably (a second history in the same place, a file that changes while it is read): the question after
// the error gets them from the hook of the tests. What the rows hold is that the code is named, to the caller and to the operator.
for (const code of ['HISTORY_IDENTITY_MISMATCH', 'HISTORY_CONFLICT']) test(`UO16 the question after the error meets ${code}: named too`, { timeout: 60_000 }, async t => {
  const w = await requiredWitness(t, { label: 'unknown-' + code.toLowerCase().replaceAll('_', '-'), cacheMs: 3_000 });
  const seen = await withOperatorLines(() => call(t, w, { at: { [STARTED.after + ' > witness/renew-read']: () => Promise.reject(new IronTrellisError(code, false, 'from the row')) }, stall: { ...STARTED, ms: 3_100 } }));
  nothingSent(w, seen.result); alarmNamed(seen, code);
});

// The wait for the anchor report: between the look at the age of the answer and the full check, the answer runs out.
const IN_WAIT = { after: 'gateway/await-018', inside: 'assertCurrent', ms: 1_100 };

for (const inside of ['assertCurrent', 'sharedPolicy']) test(`UO8 the answer runs out in the middle of the check for an anchor report (${inside}): the witness is asked once more, and the call is sent once`, { timeout: 60_000 }, async t => {
  const w = await requiredWitness(t, { label: 'unknown-in-wait', cacheMs: 0, waitMs: 20_000 });
  const { result } = await call(t, w, { at: { [IN_WAIT.after]: () => { w.f.persist(); } }, stall: { ...IN_WAIT, inside } });
  assert.equal(result.status, 'RESPONSE_RETAINED', JSON.stringify(result));
  assert.equal(w.f.countCalls(), 1);
});

test('UO9 the same, and the witness no longer answers: nothing is sent, and the outcome is unknown, not "not sent"', { timeout: 60_000 }, async t => {
  const w = await requiredWitness(t, { label: 'unknown-in-wait-down', cacheMs: 0, waitMs: 20_000 });
  const { result } = await call(t, w, { at: { [IN_WAIT.after]: () => { w.f.persist(); } }, stall: { ...IN_WAIT, work: () => { w.witness.down = true; } } });
  w.witness.down = false;
  nothingSent(w, result);
  assert.equal(result.status, 'OUTCOME_UNKNOWN', JSON.stringify(result));
  assert.notEqual(result.dispatchPerformed, false, JSON.stringify(result));
});

test('UO11 the same, and the time to wait is over: no further question, DELAYED, nothing is sent; the next run sends once', { timeout: 60_000 }, async t => {
  const w = await requiredWitness(t, { label: 'unknown-in-last-check', cacheMs: 0 }); // a wait of 0 ms: the first check is the last one
  const { result } = await call(t, w, { at: { [IN_WAIT.after]: () => { w.f.persist(); } }, stall: IN_WAIT });
  nothingSent(w, result); assert.equal(result.reason, 'DELAYED', JSON.stringify(result));
  const next = await call(t, w);
  assert.equal(next.result.status, 'RESPONSE_RETAINED', JSON.stringify(next.result)); assert.equal(w.f.countCalls(), 1);
});

const LAPSED = 'NOT_DISPATCHED_AUTHORITY_LAPSED';
// The first look into the history once the execution has begun.
const BEGUN = { after: 'gateway/await-025', inside: 'readOperation', ms: 1_100 };

test('UO12 admitted in an earlier run and never sent, without a relay: the missing file is no proof, the outcome is unknown', { timeout: 60_000 }, async t => {
  const w = await requiredWitness(t, { label: 'unknown-earlier', cacheMs: 0, relay: false });
  assert.equal((await call(t, w)).result.reason, 'DELAYED');
  const { result } = await call(t, w, { stall: BEGUN });
  nothingSent(w, result);
  assert.equal(result.status, 'OUTCOME_UNKNOWN', JSON.stringify(result)); assert.equal(result.reason, 'DISPATCH_STATE_UNCERTAIN', JSON.stringify(result)); assert.equal(result.mayHaveCommitted, true, JSON.stringify(result));
  assert.doesNotMatch(JSON.stringify(result), /[Nn]othing was (dispatched|sent)|dispatchPerformed":false/);
  w.f.persist(); // and the job is not lost
  assert.equal((await call(t, w)).result.status, 'RESPONSE_RETAINED'); assert.equal(w.f.countCalls(), 1);
});

for (const [who, close] of [
  ['the gateway', async (t, w) => { assert.equal((await call(t, w, { at: { 'gateway/await-018': () => w.f.owner.revoke('write') } })).result.status, LAPSED, 'SETUP'); return w; }],
  ['the owner, with the owner\'s key', async (t, w) => {
    assert.equal((await call(t, w)).result.reason, 'DELAYED'); await w.gateway.close(); await w.f.owner.revoke('write'); const key = w.f.config.keyFile, away = join(w.f.directory, 'session.key.away'); renameSync(key, away);
    const done = await reconcileFencedAdmission({ configFile: w.f.configFile, operationId: w.f.operationId, providerShowsNoCall: true }); assert.equal(done.status, LAPSED, 'SETUP: ' + JSON.stringify(done)); renameSync(away, key);
    return { f: w.f, witness: w.witness, gateway: await w.f.open({ anchoring: { ...w.f.anchoring, pollMs: 50 } }) };
  }],
]) test('UO18 closed as not sent by ' + who + ', and the answer runs out in a later run: the run says closed, as the history does', { timeout: 60_000 }, async t => {
  const w = await close(t, await requiredWitness(t, { label: 'unknown-closed', cacheMs: 0, relay: false })), state = w.f.state();
  assert.equal(state.admissionLapses.has(w.f.operationId), true, 'SETUP: the history shows it'); t.diagnostic('signed by ' + state.events.at(-1).type + ', a recorded outcome: ' + state.intentOutcomeStates.has(w.f.operationId));
  const { result } = await call(t, w, { stall: BEGUN }); nothingSent(w, result);
  assert.equal(result.status, LAPSED, JSON.stringify(result)); assert.notEqual(result.mayHaveCommitted, true, JSON.stringify(result));
});

test('UO13 the same with a relay whose entry never became ANCHORED: that entry is no proof either, the outcome is unknown', { timeout: 60_000 }, async t => {
  const w = await requiredWitness(t, { label: 'unknown-earlier-relay', cacheMs: 0 });
  assert.equal((await call(t, w)).result.reason, 'DELAYED');
  const { result } = await call(t, w, { stall: BEGUN });
  nothingSent(w, result);
  assert.equal(result.status, 'OUTCOME_UNKNOWN', JSON.stringify(result)); assert.equal(result.reason, 'DISPATCH_STATE_UNCERTAIN', JSON.stringify(result)); assert.equal(result.mayHaveCommitted, true, JSON.stringify(result));
  assert.doesNotMatch(JSON.stringify(result), /[Nn]othing was (dispatched|sent)|dispatchPerformed":false/);
  w.f.persist(); // and the job is not lost
  assert.equal((await call(t, w)).result.status, 'RESPONSE_RETAINED'); assert.equal(w.f.countCalls(), 1);
});

for (const same of [false, true]) test(`UO17 the job WAS sent ${same ? 'by this process ' : ''}with the relay off, its reply and its files are lost, and the relay entry was written afterwards: the outcome is unknown`, { timeout: 60_000 }, async t => {
  const own = await requiredWitness(t, { label: 'unknown-late-entry', cacheMs: 0, relay: false }), { f } = own, { attempt, report } = f.paths(); await own.gateway.close();
  // What a process sent itself it knows without any file (attempt-gone.test.mjs, AG45); of another process only the files and the history tell.
  const { createGateway: inAnotherProcess } = await import('../dist/gateway.js?another-process');
  const first = Object.create(own, { gateway: { value: await f.open({ anchoring: { ...f.anchoring, waitMs: 0, pollMs: 50 } }, same ? undefined : inAnotherProcess) } });
  assert.equal((await call(t, first)).result.reason, 'DELAYED'); f.persist();
  // The provider gets the call, and its reply can't be kept: something else is in the place of the file.
  const lost = await call(t, first, { at: { DISPATCH_START: () => { writeFileSync(report, 'in the way', { mode: 0o600 }); } } });
  assert.equal(lost.result.status, 'OUTCOME_UNKNOWN', JSON.stringify(lost.result)); assert.equal(f.countCalls(), 1);
  await first.gateway.close(); rmSync(attempt); rmSync(report);
  for (const name of readdirSync(f.config.storage)) if (/barrier/.test(name)) rmSync(join(f.config.storage, name), { recursive: true }); // the barrier record too: with it no entry is written (AG2)
  for (const name of readdirSync(f.anchoring.reportDirectory)) if (/^[0-9a-f]{64}\.json$/.test(name)) rmSync(join(f.anchoring.reportDirectory, name)); // so the next run waits
  const operator = await f.installOperator(); await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'late' });
  const gateway = await f.open({ relay: { expiresAfterMs: 60_000 }, anchoring: { ...f.anchoring, waitMs: 0, pollMs: 50 } }), w = Object.create(first, { gateway: { value: gateway } });
  const late = (await call(t, w)).result;
  if (same) assert.equal(late.status, 'OUTCOME_UNKNOWN', JSON.stringify(late)); // this process knows of the send, so it does not get as far as an entry
  else { assert.equal(late.reason, 'DELAYED'); const entry = f.state().relays.get(f.operationId); assert.equal(entry.status, 'PENDING'); assert.equal(entry.reportDigest, undefined, 'the late entry never became ANCHORED'); }
  const { result } = await call(t, w, { stall: BEGUN });
  assert.equal(f.countCalls(), 1, 'it is not sent a second time'); assert.equal(result.status, 'OUTCOME_UNKNOWN', JSON.stringify(result));
  assert.doesNotMatch(JSON.stringify(result), /[Nn]othing was (dispatched|sent)|dispatchPerformed":false|"mayHaveCommitted":false/);
});

test('UO14 the job WAS sent, only the history still knows, and the answer runs out once the execution has begun: it may have been sent', { timeout: 60_000 }, async t => {
  const w = await sent(t, 'unknown-lifted'), files = [w.f.paths().attempt, w.f.paths().report].filter(path => existsSync(path));
  assert.ok(files.includes(w.f.paths().attempt));
  for (const path of files) renameSync(path, path + '.away');
  const { result } = await call(t, w, { stall: BEGUN });
  for (const path of files) renameSync(path + '.away', path);
  neverNotSent(w, result); assert.equal(result.mayHaveCommitted, true, 'the history shows the call, and the answer says so: ' + JSON.stringify(result));
});

test('UO5 after such an answer the same job runs again: it is sent once, no more', { timeout: 60_000 }, async t => {
  const w = await requiredWitness(t, { label: 'unknown-run-again', cacheMs: 0 });
  await call(t, w, { stall: STARTED });
  assert.equal(w.f.countCalls(), 0);
  const second = await call(t, w);
  assert.equal(second.result.reason, 'DELAYED', JSON.stringify(second.result));
  w.f.persist();
  const third = await call(t, w);
  assert.equal(third.result.status, 'RESPONSE_RETAINED', JSON.stringify(third.result));
  assert.equal(w.f.countCalls(), 1);
  const fourth = await call(t, w);
  assert.equal(w.f.countCalls(), 1, JSON.stringify(fourth.result));
});
