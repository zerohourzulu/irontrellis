// How long the gateway uses an answer of the witness. It counts for max(cacheMs, 1,000) ms, and to its end: before the end the witness is
// not asked again, whatever the window, and after the end the answer is used no more.
import test from 'node:test';
import assert from 'node:assert/strict';
import { busy, busyUntil, call, nothingSent, requiredWitness, sleep, trials } from './support/required-witness-call.mjs';

const EARLY = 'execution/localExecutionWithHooks/run/declarationEvent:1'; // soon after the second answer of the witness
const WAIT = 'gateway/await-018'; // the look for an anchor report: the last long stretch before the call is sent
const asksAfter = (steps, step) => { assert.ok(steps.includes(step), 'the call reached ' + step); return steps.slice(steps.indexOf(step)).filter(name => name.startsWith('witness/')); };

// The stretch ends when the answer has this age, not after a fixed time. When a machine is so slow that a step is not reached, the row says so.
for (const [cacheMs, age] of [[3_000, 1_650], [10_000, 6_000]]) test(`WA1 more than half of the window is used (cacheMs ${cacheMs}): the call goes on with that answer and asks no further question`, { timeout: 180_000 }, trials(async t => {
  const w = await requiredWitness(t, { label: 'age-half-' + cacheMs, cacheMs });
  const { result, steps } = await call(t, w, { at: { [WAIT]: () => busyUntil(w.askedAt + age) } });
  nothingSent(w, result);
  assert.equal(result.reason, 'DELAYED', 'only the anchor report is missing: ' + JSON.stringify(result));
  assert.deepEqual(asksAfter(steps, WAIT), []);
}));

test('WA2 the witness is down while its answer still counts: the call goes on with that answer', { timeout: 180_000 }, trials(async t => {
  const w = await requiredWitness(t, { label: 'age-down', cacheMs: 3_000 });
  const { result, steps } = await call(t, w, { at: { [WAIT]: () => { w.witness.down = true; busyUntil(w.askedAt + 1_650); } } });
  w.witness.down = false;
  nothingSent(w, result);
  assert.equal(result.reason, 'DELAYED', JSON.stringify(result));
  assert.deepEqual(asksAfter(steps, WAIT), []);
}));

test('WA3 the old answer is never used past its end: the witness is down, and the time runs out', { timeout: 180_000 }, trials(async t => {
  const w = await requiredWitness(t, { label: 'age-never-longer', cacheMs: 0 });
  const { result } = await call(t, w, { at: { [WAIT]: () => { w.witness.down = true; w.f.persist(); busy(1_050); } } });
  w.witness.down = false;
  nothingSent(w, result); // the anchor report is there, so only the age of the answer keeps the call back
  assert.notEqual(result.reason, 'DELAYED', JSON.stringify(result));
}));

test('WA4 the default of 60 seconds: an answer 31 seconds old brings no further question', { timeout: 360_000 }, trials(async t => {
  const quick = await requiredWitness(t, { label: 'default-quick', cacheMs: 60_000 }), slow = await requiredWitness(t, { label: 'default-slow', cacheMs: 60_000 });
  const a = await call(t, quick);
  assert.equal(a.result.reason, 'DELAYED', JSON.stringify(a.result));
  const b = await call(t, slow, { at: { [EARLY]: () => sleep(31_000) } });
  assert.equal(b.result.reason, 'DELAYED', JSON.stringify(b.result));
  assert.equal(b.questions, a.questions);
}));
