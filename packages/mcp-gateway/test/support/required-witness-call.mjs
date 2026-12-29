// One gateway call with a relay and one required witness, and the things that can happen in the middle of it. For the rows about
// the age of a witness answer (witness-answer-age.test.mjs, witness-unknown-outcome.test.mjs).
import assert from 'node:assert/strict';
import fs, { copyFileSync, existsSync, mkdirSync, readdirSync } from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import { dirname, join } from 'node:path';
import { startFakeWitness } from '../../../core/test/helpers/fake-witness.mjs';
import { setH2AwaitHook } from '../../../core/test/support/seams-live.mjs';
import { relayStorageFixture, relayTitle } from './relay-storage-fixture.mjs';

export const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
export const busyUntil = end => { while (performance.now() < end); };
export const busy = ms => busyUntil(performance.now() + ms);

// A row needs its SETUP: the slow disk call at the right place, a step that is reached, an opening or a preparing call with an answer that
// still counts. On a machine that is slower than that answer counts, the setup may not come about, and then nothing was tested. Only such an error
// is marked here, and only when so much time had really passed, but not far more (then something hung, and that stays red); `trials` then gives the row a fresh fixture, three times at most. Without a mark
// an error ends the row at once, and once the setup is there the tested call is never repeated.
const noSetup = new WeakSet();
export const trials = row => async t => {
  for (let trial = 1; ; trial += 1) {
    const cleanups = [], left = [], own = { after: work => { cleanups.push(work); }, diagnostic: text => t.diagnostic(trial === 1 ? text : `trial ${trial}: ${text}`) };
    let failed = false, failure;
    try { await row(own); } catch (error) { failed = true; failure = error; }
    for (const work of cleanups) { try { await work(); } catch (error) { left.push(error); } }
    const again = failed && noSetup.has(failure);
    if (failed && (!again || trial === 3 || t.signal.aborted)) { for (const error of left) t.diagnostic('the cleanup failed too: ' + error); throw failure; }
    if (left.length > 0) throw left.length === 1 ? left[0] : new AggregateError(left, 'the cleanup of this row failed');
    if (!again) return;
    t.diagnostic(`trial ${trial}: the setup did not come about, so nothing was tested; a fresh one follows: ${String(failure.message).slice(0, 400)}`);
  }
};
/** From this many ms on a slow machine explains nothing any more. */
const tooLong = countsFor => countsFor + 10_000;
/** The provider had this job before: no answer may say that it was not sent, in words or in a field. */
const neverCalledNotSent = result => {
  assert.doesNotMatch(JSON.stringify(result), /NOT_DISPATCHED|NOT_STARTED|NOT_ADMITTED|[Nn]othing was (dispatched|sent)/);
  assert.notEqual(result.dispatchPerformed, false, 'the job was sent: ' + JSON.stringify(result));
  assert.notEqual(result.mayHaveCommitted, false, 'the job was sent: ' + JSON.stringify(result));
};
/** Runs the check; when it fails and `slow` holds, the setup did not come about. The error stays as it is. */
const setupCheck = (slow, check) => { try { check(); } catch (error) { if (slow) noSetup.add(error); throw error; } };

export async function requiredWitness(t, { label, cacheMs, waitMs = 0, relay = true, expectedStickyRollbackClose = false, expectedStickySplitViewClose = false }) {
  const f = await relayStorageFixture(t, { label, expectedStickyRollbackClose, expectedStickySplitViewClose });
  if (relay) { const operator = await f.installOperator(); await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: label }); }
  const countsFor = Math.max(cacheMs, 1_000);
  let askedAt;
  const witness = await startFakeWitness({ name: label, observeRequest: () => { askedAt = performance.now(); } });
  f.addCleanup(() => witness.close());
  await f.owner.addWitness({ url: witness.url, verifierKey: witness.verifierKey }, { mode: 'sync', requireOnOpen: true, cacheMs });
  // The opening needs an answer that still counts. When it finds none, the row says how old the last one was: a machine that stood still
  // for a second can then be told from a fault.
  const open = async (options, create) => { const opening = performance.now(); try { return await f.open(options, create); } catch (error) {
    const waited = performance.now() - Math.min(opening, askedAt ?? opening);
    if (error?.code === 'WITNESS_UNAVAILABLE' && waited > countsFor && waited < tooLong(countsFor)) noSetup.add(error);
    t.diagnostic(`the opening of the gateway failed after ${Math.round(performance.now() - opening)} ms; the last question reached the witness ${askedAt === undefined ? 'never' : Math.round(performance.now() - askedAt) + ' ms ago'}, an answer counts for ${countsFor} ms`);
    throw error; } };
  const gateway = await open({ ...(relay ? { relay: { expiresAfterMs: 60_000 } } : {}), anchoring: { ...f.anchoring, waitMs, pollMs: 50 } });
  t.after(() => setH2AwaitHook(undefined));
  return { f, witness, gateway, open, countsFor, /** When the last question reached the witness: the age of its answer, a few ms more. */ get askedAt() { return askedAt; } };
}

/**
 * Runs the call. `at` = { name of a step: work }: the work is done once, when the step begins. It may be busy (nothing else runs,
 * as in a slow disk call) or give a promise. The name 'a > b' is the step b, once the step a has begun. `stall` = { after, inside, ms, work }: once the step `after` has begun, the first disk
 * call that the gateway makes inside its own function `inside` takes `ms` longer.
 */
export async function call(t, w, { at = {}, stall } = {}) {
  const todo = { ...at }, begunSteps = new Set(), steps = [], before = w.witness.state.requests.length, sentBefore = w.f.countCalls(), begun = performance.now(), answered = w.askedAt ?? begun;
  let armed = false, stalled = false;
  const names = ['lstatSync', 'statSync', 'openSync', 'readFileSync'], real = names.map(name => fs[name]);
  const put = values => { names.forEach((name, i) => { fs[name] = values[i]; }); syncBuiltinESMExports(); };
  if (stall !== undefined) put(names.map((_, i) => Object.assign(function (...args) {
    if (armed) {
      const limit = Error.stackTraceLimit; Error.stackTraceLimit = 60;
      const stack = new Error().stack; Error.stackTraceLimit = limit;
      if (new RegExp(`\\b${stall.inside}\\b`).test(stack)) { armed = false; stalled = true; stall.work?.(); busy(stall.ms); }
    }
    return real[i].apply(this, args);
  }, real[i])));
  // Not an async function: a promise at every other step would change the order of the steps.
  setH2AwaitHook(name => {
    if (stall !== undefined && !stalled && name === stall.after) armed = true;
    const key = [name, ...[...begunSteps].map(earlier => `${earlier} > ${name}`)].find(one => todo[one] !== undefined);
    begunSteps.add(name); steps.push(name);
    if (key !== undefined) { const work = todo[key]; delete todo[key]; return work(); }
  });
  let result;
  try { result = await w.gateway.run('create_incident_ticket', relayTitle); }
  finally { setH2AwaitHook(undefined); if (stall !== undefined) put(real); }
  const ms = performance.now() - begun, questions = w.witness.state.requests.length - before;
  t.diagnostic(`${result.status} ${result.reason ?? ''} after ${Math.round(ms)} ms, ${questions} requests to the witness, ${w.f.countCalls()} calls sent`);
  // Without its setup the row's own checks don't run, but two things hold in every row: nothing is sent without an anchor report or a second time,
  // and a job that was sent is never called not sent.
  if (Object.keys(todo).length > 0 || (stall !== undefined && !stalled)) {
    const mayBeSent = sentBefore === 0 && readdirSync(w.f.anchoring.reportDirectory).some(name => /^[0-9a-f]{64}\.json$/.test(name));
    assert.ok(w.f.countCalls() - sentBefore <= (mayBeSent ? 1 : 0), 'a call was sent that must not be sent: ' + JSON.stringify(result));
    if (w.f.countCalls() > 0) neverCalledNotSent(result); // sent before, or by this very call
  }
  // The gateway asks early once half of the time is used, so from then on a step can fall out. Once the slow disk call
  // has happened the setup is there: a step that is missing then is a result.
  const passed = performance.now() - Math.min(begun, answered), slow = !stalled && passed > w.countsFor / 2 && passed < tooLong(w.countsFor);
  setupCheck(slow, () => assert.deepEqual(Object.keys(todo), [], 'the call reached every step at which this row does something'));
  if (stall !== undefined) setupCheck(slow, () => assert.equal(stalled, true, `SETUP, not a result: the call ended after ${Math.round(ms)} ms, before the slow disk call happened: ${JSON.stringify(result)}`));
  return { result, ms, questions, steps };
}

/** A call that only prepares the row: it waits for the anchor report. Refused because the answer ran out on the way, it prepared nothing. */
export async function prepared(t, w) {
  const before = w.f.countCalls(), { result, ms } = await call(t, w);
  if (result.reason !== 'DELAYED' && before > 0) neverCalledNotSent(result);
  const ranOut = ms > w.countsFor && ms < tooLong(w.countsFor) && result.status === 'REFUSED' && ['ACCESS_NOT_CURRENT', 'WITNESS_UNAVAILABLE'].includes(result.reason);
  setupCheck(ranOut && w.f.countCalls() === before && !existsSync(w.f.paths().attempt), () => assert.equal(result.reason, 'DELAYED', JSON.stringify(result)));
  return result;
}

/** Nothing left the gateway: no call at the upstream, no attempt file. */
export function nothingSent({ f }, result) {
  assert.equal(f.countCalls(), 0, JSON.stringify(result));
  assert.equal(existsSync(f.paths().attempt), false, JSON.stringify(result));
}

/** Does `work`, then sets the history files back to before it: only the witness still knows. Gives the way to undo that. */
export async function onlyTheWitnessKnows({ f, witness }, work) {
  const history = f.local.historyFile, folder = dirname(history), base = history.slice(folder.length + 1);
  const copy = (from, to) => { for (const entry of readdirSync(from, { withFileTypes: true })) if (entry.isFile() && entry.name.startsWith(base) && !entry.name.includes('lock')) copyFileSync(join(from, entry.name), join(to, entry.name)); };
  const before = join(f.directory, 'before'), after = join(f.directory, 'after'), known = witness.state.statements.length;
  mkdirSync(before); mkdirSync(after);
  copy(folder, before);
  await work(f);
  assert.ok(witness.state.statements.length > known, 'the witness has the change');
  copy(folder, after); copy(before, folder);
  return () => copy(after, folder);
}
