// The wait for an anchor report (waitMs) and the required witness. An answer of the witness counts for max(cacheMs, 1000) ms. A wait
// may be longer than that: the gateway then asks the witness again, and it never decides on an answer that ran out.
// In 1.0.0-rc.4 rows AW1, AW2, AW3, AW7 and AW8 with cacheMs 0 are red: the wait ends with ACCESS_NOT_CURRENT when the answer runs
// out. Rows AW4 to AW6 and AW8 with cacheMs 60,000 hold there too, and keep a repair from going on with the old answer.
import test from 'node:test';
import assert from 'node:assert/strict';
import { copyFileSync, existsSync, mkdirSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { startFakeWitness } from '../../core/test/helpers/fake-witness.mjs';
import { inWords, measured, stallOf } from '../../core/test/helpers/machine-time.mjs';
import { setH2AwaitHook } from '../../core/test/support/seams-live.mjs';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';

const POLL = 'anchor-barrier/await-002';
// While no new report comes, no decision is due: the witness is asked at most once in this time. After the wait's time is over it is not asked again for the wait (AW10, AW11).
// What the gateway can see by itself, in its own history, it still looks at in every poll (AW8).
const QUESTION_EVERY_MS = 10_000;
// The end of the call may ask once more (its final read of the operation).
const AFTER_WAIT = 1;
// The answer can also run out before the wait begins. That is not what these rows are about, but it stays red, unless this run
// measured a stall of the disk that explains the whole overrun (helpers/machine-time.mjs). Once the wait has begun, nothing is
// invalid. The normal figures are fixed: 461 calls and 28 ms (25 to 30) while the first answer counts, at most 633 calls and 80 ms
// while a later one does, up to the beginning of the wait. Source: these rows on Node 22.23.5 and 24.19.0, local disk, 24 December 2026.
const FIRST_ANSWER_DISK = { calls: 461, ms: 28 }, LATER_ANSWER_DISK = { calls: 633, ms: 80 };
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

/** One gateway that waits; `during` = [[ms after the first poll, work], ...] runs inside the wait, between two polls. */
async function waiting(t, m, { label, cacheMs, waitMs, during = [], prepare, expectedStickyRollbackClose = false }) {
  const f = await relayStorageFixture(t, { label, expectedStickyRollbackClose });
  const operator = await f.installOperator();
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'anchor wait rows' });
  const witness = await startFakeWitness({ name: label });
  f.addCleanup(() => witness.close());
  const questions = [], push = witness.state.requests.push, counts = Math.max(cacheMs, 1_000);
  witness.state.requests.push = function (...items) { questions.push(performance.now()); return push.apply(this, items); };
  await f.owner.addWitness({ url: witness.url, verifierKey: witness.verifierKey }, { mode: 'sync', requireOnOpen: true, cacheMs });
  await prepare?.(f);
  const gateway = await f.open({ relay: { expiresAfterMs: 60_000 }, anchoring: { ...f.anchoring, waitMs, pollMs: 50 } });
  const todo = [...during], polls = [], asked = [];
  let sentAt;
  // Not an async function: a promise at every other step would change the order of the steps.
  setH2AwaitHook(name => {
    if (name === 'DISPATCH_START') sentAt = performance.now();
    if (name !== POLL) return;
    polls.push(performance.now()); asked.push(witness.state.requests.length);
    if (todo.length > 0 && polls.at(-1) - polls[0] >= todo[0][0]) return todo.shift()[1](f, witness);
  });
  t.after(() => setH2AwaitHook(undefined));
  // The gateway goes on with the answer from before the call while it counts. With a short window that answer could run out while the call
  // is prepared, on a slow machine only. So the call begins once it has run out: the gateway then asks anew and has the whole window.
  if (counts < 10_000) for (let left; (left = questions.at(-1) + counts + 50 - performance.now()) > 0;) await sleep(left);
  const from = performance.now(), before = questions.length > 0 && from - questions.at(-1) <= counts ? questions.length - 1 : questions.length;
  t.diagnostic(`when the call began, the last answer of the witness was ${Math.round(from - questions.at(-1))} ms old and ${before < questions.length ? 'still counted' : 'counted no more'}`);
  const result = await gateway.run('create_incident_ticket', relayTitle), endedAt = performance.now();
  setH2AwaitHook(undefined);
  t.diagnostic(`${result.status} ${result.reason ?? ''} after ${Math.round(performance.now() - from)} ms, ${polls.length} polls, ${polls.length === 0 ? 0 : asked.at(-1) - asked[0]} questions to the witness between the first and the last poll`);
  const end = performance.now(), aged = questions.slice(before).map((at, i, all) => ({ ms: (all[i + 1] ?? end) - at, disk: m.disk.between(at, all[i + 1] ?? end), normal: i === 0 ? FIRST_ANSWER_DISK : LATER_ANSWER_DISK }));
  const oldest = aged.reduce((a, b) => (b.ms > a.ms ? b : a), { ms: 0 });
  m.invalidIf(() => polls.length === 0 && oldest.ms > counts && oldest.ms - stallOf(oldest.disk, oldest.normal) <= counts && f.countCalls() === 0 && !existsSync(f.paths().attempt)
    ? `a witness answer counts for ${counts} ms, and one got ${Math.round(oldest.ms)} ms old before the wait began; since it was asked for, ${inWords(oldest.disk)}; the call was answered ${result.status} ${result.reason}` : undefined);
  if (polls.length === 0) t.diagnostic('the wait never began: ' + aged.map((a, i) => `answer ${i + 1} got ${Math.round(a.ms)} ms old, ${inWords(a.disk)}`).join('; '));
  assert.equal(todo.length, 0, 'the wait lasted long enough for everything this row does in it');
  return { f, witness, result, polls, asked, questions, sentAt, endedAt, waitedMs: performance.now() - from };
}
const report = f => { f.persist(); };
const nothingSent = ({ f, result }) => {
  assert.equal(f.countCalls(), 0, JSON.stringify(result));
  assert.equal(existsSync(f.paths().attempt), false, JSON.stringify(result));
  assert.ok(['NOT_DISPATCHED', 'NOT_DISPATCHED_AUTHORITY_LAPSED', 'STOPPED', 'OUTCOME_UNKNOWN'].includes(result.status), JSON.stringify(result));
};

for (const [cacheMs, waitMs] of [[0, 3_000], [1_500, 4_000]]) {
  const name = `cacheMs ${cacheMs}, waitMs ${waitMs}`;
  test(`AW1 a wait longer than the witness answer counts ends as DELAYED when no report comes (${name})`, { timeout: 60_000 }, t => measured(t, async (t, m) => {
    let recorded;
    const w = await waiting(t, m, { label: 'wait-no-report', cacheMs, waitMs, during: [[0, f => { recorded = f.state().events.filter(event => event.data.intentId === f.operationId).map(event => event.type); }]] });
    assert.deepEqual(recorded, ['TRANSACTION_INTENT_DECLARED', 'TRANSACTION_INTENT_ADMITTED', 'RELAY_INTENT_RECORDED'], 'what is recorded when the wait begins');
    nothingSent(w);
    assert.equal(w.result.status, 'NOT_DISPATCHED', JSON.stringify(w.result));
    assert.equal(w.result.reason, 'DELAYED', JSON.stringify(w.result));
    assert.ok(w.waitedMs >= waitMs, `the whole wait was used: ${w.waitedMs.toFixed(0)} ms`);
  }));
  test(`AW2 a report that comes after the witness answer ran out is used: the call is sent once (${name})`, { timeout: 60_000 }, t => measured(t, async (t, m) => {
    const w = await waiting(t, m, { label: 'wait-late-report', cacheMs, waitMs: waitMs + 6_000, during: [[Math.max(cacheMs, 1_000) + 1_000, report]] });
    assert.equal(w.result.status, 'RESPONSE_RETAINED', JSON.stringify(w.result));
    assert.equal(w.f.countCalls(), 1);
  }));
}

test('AW3 after a long wait the call is sent on a new answer of the witness, at most 1,000 ms old', { timeout: 60_000 }, t => measured(t, async (t, m) => {
  const w = await waiting(t, m, { label: 'wait-asks-again', cacheMs: 0, waitMs: 9_000, during: [[2_000, report]] });
  assert.equal(w.result.status, 'RESPONSE_RETAINED', JSON.stringify(w.result));
  const last = w.questions.filter(at => at <= w.sentAt).at(-1);
  t.diagnostic(`the answer was ${Math.round(w.sentAt - last)} ms old when the call was sent`);
  assert.ok(last > w.polls[0], 'the witness was asked again after the wait began and before the call was sent');
  assert.ok(w.sentAt - last <= 1_000, `the answer was ${(w.sentAt - last).toFixed(0)} ms old when the call was sent`);
}));

test('AW4 the owner withdraws the access during the wait: the report that follows sends nothing', { timeout: 60_000 }, t => measured(t, async (t, m) => {
  const w = await waiting(t, m, { label: 'wait-revoked', cacheMs: 0, waitMs: 5_000, during: [[0, async f => { await f.owner.revoke('write'); f.persist(); }]] });
  nothingSent(w);
  assert.notEqual(w.result.reason, 'DELAYED', 'refused for the access, not for the missing report: ' + JSON.stringify(w.result));
}));

// The history files are set back to before the withdrawal, so that only the witness still knows of it.
test('AW5 the access is withdrawn during the wait and only the witness knows: nothing is sent on the old answer', { timeout: 60_000 }, t => measured(t, async (t, m) => {
  let restore = () => {};
  const w = await waiting(t, m, { label: 'wait-witness-knows', cacheMs: 0, waitMs: 6_000, expectedStickyRollbackClose: true, during: [[0, async (f, witness) => {
    const history = f.local.historyFile, folder = dirname(history), base = history.slice(folder.length + 1), before = join(f.directory, 'before'), after = join(f.directory, 'after');
    const copy = (from, to) => { for (const name of readdirSync(from)) if (name.startsWith(base) && !name.includes('lock') && !readdirSync(from, { withFileTypes: true }).find(e => e.name === name).isDirectory()) copyFileSync(join(from, name), join(to, name)); };
    mkdirSync(before); mkdirSync(after);
    copy(folder, before); f.persist();
    const head = () => witness.state.statements.length, known = head();
    await f.owner.revoke('write');
    assert.ok(head() > known, 'the witness has the withdrawal');
    copy(folder, after); copy(before, folder);
    restore = () => copy(after, folder);
    await sleep(1_200); // the answer the wait began with has run out
  }]] });
  const calls = w.f.countCalls(), attempt = existsSync(w.f.paths().attempt);
  restore();
  assert.equal(calls, 0, JSON.stringify(w.result)); assert.equal(attempt, false);
  // The reason matters: the new answer is compared with the history, not only taken for its age. Another guard refuses too when that
  // comparison is missing, with WITNESS_UNAVAILABLE.
  assert.equal(w.result.reason, 'HISTORY_DIVERGED', JSON.stringify(w.result));
  assert.equal(w.result.status, 'NOT_DISPATCHED', JSON.stringify(w.result));
}));

test('AW6 the witness does not answer when it is asked again: refused, never sent on the old answer', { timeout: 60_000 }, t => measured(t, async (t, m) => {
  const w = await waiting(t, m, { label: 'wait-witness-down', cacheMs: 0, waitMs: 5_000, during: [[0, async (f, witness) => { witness.down = true; f.persist(); await sleep(1_200); }]] });
  w.witness.down = false;
  nothingSent(w);
  assert.ok(['ACCESS_NOT_CURRENT', 'WITNESS_UNAVAILABLE'].includes(w.result.reason), JSON.stringify(w.result));
}));

test('AW7 a wait without a new report asks the witness once in ten seconds and once at its end, not at every poll', { timeout: 60_000 }, t => measured(t, async (t, m) => {
  const w = await waiting(t, m, { label: 'wait-few-questions', cacheMs: 0, waitMs: 5_000 });
  const lasted = w.polls.at(-1) - w.polls[0], questions = w.asked.at(-1) - w.asked[0];
  assert.equal(w.result.reason, 'DELAYED', JSON.stringify(w.result));
  assert.ok(w.polls.length > 5, 'the wait polled');
  assert.ok(w.witness.state.requests.length - w.asked[0] <= AFTER_WAIT + 1 + Math.floor(lasted / QUESTION_EVERY_MS), `${questions} questions in ${lasted.toFixed(0)} ms, ${w.witness.state.requests.length - w.asked[0]} with the end of the call`);
}));

// With cacheMs 60,000 the first answer lasts for the whole wait: what the gateway sees by itself today. With cacheMs 0 it has run out.
for (const cacheMs of [60_000, 0]) for (const [change, work, status] of [['the owner withdraws the access', f => f.owner.revoke('write'), 'NOT_DISPATCHED_AUTHORITY_LAPSED'], ['the owner fences the session', f => f.owner.advanceEpoch({ agent: 'worker', from: 1, to: 2 }), 'STOPPED']])
  test(`AW8 ${change} ${cacheMs === 0 ? 'after the witness answer ran out: the wait ends at once, not at the next question to the witness' : 'while the witness answer still counts: the wait ends at once'} (cacheMs ${cacheMs})`, { timeout: 60_000 }, t => measured(t, async (t, m) => {
    let changedAt;
    const w = await waiting(t, m, { label: 'wait-local-change', cacheMs, waitMs: 9_000, during: [[2_000, async f => { await work(f); changedAt = performance.now(); }]] });
    const after = w.endedAt - changedAt;
    t.diagnostic(`the call ended ${Math.round(after)} ms after the change`);
    nothingSent(w);
    assert.equal(w.result.status, status, JSON.stringify(w.result));
    assert.ok(after < 2_000, `the call ended ${after.toFixed(0)} ms after the change`);
  }));

// Nothing is written when a grant ends by the clock, so the history doesn't change and no decision is due. With cacheMs 0 the gateway
// may notice the end only with its next question, up to ten seconds later. What it must hold: the report that comes then sends nothing.
for (const cacheMs of [60_000, 0])
  test(`AW9 the grant ends by the clock in a quiet stretch of the wait, then the report comes: refused, nothing sent (cacheMs ${cacheMs})`, { timeout: 60_000 }, t => measured(t, async (t, m) => {
    let endsAt, reportedAt;
    const w = await waiting(t, m, { label: 'wait-grant-ends', cacheMs, waitMs: 15_000, prepare: async f => {
      await f.owner.revoke('write');
      endsAt = Date.now() + 5_000;
      await f.owner.grant({ id: 'write-short', to: 'worker', actions: ['create-ticket', 'create_ticket'], resources: ['queue:incident'], expiresAt: endsAt });
    }, during: [[0, () => { assert.ok(Date.now() < endsAt, 'the wait began while the grant was valid'); }],
      ...(cacheMs === 0 ? [[7_000, f => { assert.ok(Date.now() > endsAt, 'the grant has ended'); f.persist(); reportedAt = performance.now(); }]] : [])] });
    nothingSent(w);
    assert.equal(w.result.status, 'NOT_DISPATCHED_AUTHORITY_LAPSED', JSON.stringify(w.result));
    if (cacheMs === 0) assert.ok(w.endedAt - reportedAt < 2_000, `the call ended ${(w.endedAt - reportedAt).toFixed(0)} ms after the report`);
  }));

test('AW10 a question that is under way when the time is over may end, and a report found then is used: the call is sent once', { timeout: 60_000 }, t => measured(t, async (t, m) => {
  const waitMs = 4_000, w = await waiting(t, m, { label: 'wait-open-question', cacheMs: 0, waitMs, during: [[0, async (f, witness) => {
    await sleep(2_000); f.persist(); // the answer has run out: the new report brings a question, and that takes four seconds
    witness.state.delayRequests = { match: /./, ms: 4_000 }; setTimeout(() => { witness.state.delayRequests = undefined; }, 1_500);
  }]] });
  assert.equal(w.result.status, 'RESPONSE_RETAINED', JSON.stringify(w.result)); assert.equal(w.f.countCalls(), 1);
  assert.ok(w.sentAt - w.polls[0] > waitMs, 'the question ended after the time was over');
}));

test('AW11 no question for the wait begins after its time is over: a report that comes then is left for the next run', { timeout: 60_000 }, t => measured(t, async (t, m) => {
  const waitMs = 2_000, w = await waiting(t, m, { label: 'wait-over', cacheMs: 0, waitMs, during: [[0, async f => { await sleep(waitMs + 100); f.persist(); }]] });
  nothingSent(w); assert.equal(w.result.reason, 'DELAYED', JSON.stringify(w.result));
}));