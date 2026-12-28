import '../../../scripts/test-runner-only.mjs'; import test from 'node:test';
import assert from 'node:assert/strict';
import { entryBeforeAdditions, entryChanges, onlyEntryDiffers } from '../dist/server-entry-change.js';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';

// An exactly-once job is admitted with its server's whole entry in gateway.json. With another entry no run sends it and no kept reply is
// shown. The answers say why, without telling the agent what changed; the operator's line names it, never a value. Nothing is sent, signed or permitted.
const NAME = 'IT_ROW_ADDED_TOKEN', OTHER = 'IT_ROW_KEPT_TOKEN', VALUE = 'value-that-no-answer-shows', ARGUMENT = '--argument-that-no-line-shows';
process.env[NAME] = VALUE; process.env[OTHER] = VALUE;
const JOB = 'create_incident_ticket', run = (g, input = relayTitle) => g.run(JOB, input), status = g => g.status(JOB);
const CHANGED = /The operator changed this server's entry in the gateway's settings after this job was admitted/;
const WAITS = /so the gateway doesn't send the job now\. Tell the operator, and don't make the call in another way\./, MAYBE = /The job may already have been sent; if a reply was kept, it can't be shown now\./;
const env = u => ({ ...u, env: [NAME] }), reviewed = u => ({ ...u, envReviewed: [NAME] }), args = u => ({ ...u, args: [...u.args, ARGUMENT] });
async function lines(work) {
  const write = process.stderr.write, seen = [];
  process.stderr.write = function (chunk, ...rest) { if (/SERVER_ENTRY_CHANGED/.test(String(chunk))) seen.push(String(chunk)); return write.call(this, chunk, ...rest); };
  try { return { value: await work(), told: seen.map(line => JSON.parse(line)) }; } finally { process.stderr.write = write; }
}
async function waiting(t, entry = u => u) {
  const f = await relayStorageFixture(t, { label: 'entry' }), base = f.config.upstreams.map(entry), first = await f.open({ upstreams: base });
  assert.equal((await run(first)).reason, 'DELAYED'); await first.close(); return { f, base };
}
function hides(answers) { const text = JSON.stringify(answers); for (const secret of [NAME, OTHER, VALUE, ARGUMENT, 'envReviewed']) assert.ok(!text.includes(secret), 'the agent is not told: ' + secret); assert.doesNotMatch(text, /env\\?"|args/, 'not even which part of the entry changed'); }

for (const [what, change, changes] of [
  ['a name was added to env', env, [NAME + ' was added to "env"']], ['a name was added to envReviewed', reviewed, [NAME + ' was added to "envReviewed"']], ['an argument was added', args, ['"args" changed']],
]) test('SE1 a job that waits, ' + what + ': status and run keep their answers and say why, the operator is told once, and with the old entry it is sent once', { timeout: 60_000 }, async t => {
  const { f, base } = await waiting(t); f.persist(); const before = f.historyBytes();
  const { value: answers, told } = await lines(async () => { const g = await f.open({ upstreams: base.map(change) }), all = [status(g), await run(g), status(g), await run(g)]; await g.close(); return all; });
  assert.deepEqual(answers.map(a => [a.status, a.reason]), [['NOT_DISPATCHED', 'NOT_STARTED'], ['NOT_DISPATCHED', 'ADMISSION_MISMATCH'], ['NOT_DISPATCHED', 'ADMISSION_MISMATCH'], ['NOT_DISPATCHED', 'ADMISSION_MISMATCH']]);
  for (const one of answers) { assert.match(one.notice ?? '', CHANGED); assert.match(one.notice, WAITS); } hides(answers);
  assert.equal(told.length, 1, JSON.stringify(told)); assert.deepEqual([told[0].job, told[0].operationId, told[0].server, told[0].changes], [JOB, f.operationId, 'tickets', changes]);
  assert.match(told[0].nextStep, /Put the old entry back in gateway\.json/); for (const secret of [VALUE, ARGUMENT]) assert.ok(!JSON.stringify(told).includes(secret));
  assert.equal(f.countCalls(), 0); assert.deepEqual(f.historyBytes(), before, 'nothing is signed');
  const back = await f.open({ upstreams: base }); assert.equal((await run(back)).status, 'RESPONSE_RETAINED'); assert.equal(f.countCalls(), 1);
});

test('SE2 without live anchoring only an added name can be told: run says so, status stays; a name taken out changes nothing in the answers', { timeout: 60_000 }, async t => {
  const { f, base } = await waiting(t, u => ({ ...u, env: [OTHER] }));
  const look = upstreams => lines(async () => { const g = await f.open({ upstreams, anchoring: undefined }), all = [status(g), await run(g)]; await g.close(); return all; });
  const added = await look(base.map(u => ({ ...u, env: [OTHER, NAME] }))), gone = await look(base.map(({ env: _env, ...u }) => u));
  for (const { value } of [added, gone]) { assert.deepEqual(value.map(a => a.reason), ['RECOVERY_PERMIT_REQUIRED', 'OPERATION_CONFLICT'], JSON.stringify(value)); assert.doesNotMatch(value[0].notice ?? '', CHANGED); hides(value); }
  assert.match(added.value[1].notice ?? '', CHANGED); assert.match(added.value[1].notice, MAYBE); assert.deepEqual(added.told.map(l => l.changes), [[NAME + ' was added to "env"']]);
  assert.match(added.told[0].nextStep, /look at the provider first/);
  assert.equal(gone.value[1].notice, undefined, JSON.stringify(gone.value)); assert.deepEqual(gone.told, []); assert.equal(f.countCalls(), 0);
});

test('SE3 a job that was sent: status and run say that a kept reply can not be shown now, there is no second call, and with the old entry the reply is shown', { timeout: 60_000 }, async t => {
  const { f, base } = await waiting(t); f.persist(); const first = await f.open(); assert.equal((await run(first)).status, 'RESPONSE_RETAINED'); await first.close(); assert.equal(f.countCalls(), 1);
  const { value: answers, told } = await lines(async () => { const g = await f.open({ upstreams: base.map(env) }), all = [status(g), await run(g)]; await g.close(); return all; });
  for (const one of answers) { assert.equal(one.status, 'OUTCOME_UNKNOWN', JSON.stringify(one)); assert.match(one.notice ?? '', CHANGED); assert.match(one.notice, MAYBE); assert.doesNotMatch(one.notice, WAITS); }
  hides(answers); assert.equal(told.length, 1); assert.match(told[0].nextStep, /A kept reply is shown again when the old entry is back/); assert.equal(f.countCalls(), 1);
  const back = await f.open({ upstreams: base }); assert.equal(status(back).status, 'RESPONSE_RETAINED'); assert.equal((await run(back)).status, 'RECONCILIATION_ONLY', 'as for every job that was sent'); assert.equal(f.countCalls(), 1);
});

test('SE4 another entry and other arguments: the plain refusal of today, no sentence and no line; the same entry: no sentence and no line', { timeout: 60_000 }, async t => {
  const { f, base } = await waiting(t);
  const { value, told } = await lines(async () => {
    const g = await f.open({ upstreams: base.map(env) }), other = await run(g, { title: 'Another title' }); await g.close();
    const same = await f.open({ upstreams: base }), rest = [status(same), await run(same), await run(same, { title: 'Another title' })]; await same.close(); return [other, ...rest];
  });
  assert.deepEqual([value[0].status, value[0].reason], ['NOT_DISPATCHED', 'ADMISSION_MISMATCH']); assert.deepEqual([value[3].status, value[3].reason], ['NOT_DISPATCHED', 'ADMISSION_MISMATCH']);
  for (const one of value) assert.doesNotMatch(one.notice ?? '', CHANGED); assert.deepEqual(told, []); assert.equal(f.countCalls(), 0);
});

test('SE5 what differs is named without a value, and only the entry may differ', () => {
  const entry = { id: 's', command: '/a', args: ['x'], env: ['A_KEY', 'B_KEY'] }, terms = { tool: 't', upstream: entry, arguments: { n: 1 } };
  assert.deepEqual(entryChanges(entry, { ...entry, env: ['B_KEY', 'A_KEY'] }), ['the order in "env" changed']);
  assert.deepEqual(entryChanges(entry, { ...entry, env: ['A_KEY'], envReviewed: ['B_KEY'] }), ['B_KEY was taken out of "env"', 'B_KEY was added to "envReviewed"']);
  assert.deepEqual(entryChanges(entry, { ...entry, command: '/b', args: ['secret'], cwd: '/c' }), ['"args" changed', '"command" changed', '"cwd" changed']); assert.deepEqual(entryChanges(entry, { ...entry }), []);
  const moved = { ...terms, upstream: { ...entry, command: '/b' } };
  assert.equal(onlyEntryDiffers(terms, moved), true); assert.equal(onlyEntryDiffers(terms, terms), false); assert.equal(onlyEntryDiffers(terms, { ...moved, tool: 'u' }), false);
  const before = { ...entry, env: ['A_KEY'] }, fits = value => JSON.stringify(value.upstream.env) === '["A_KEY"]';
  assert.deepEqual(entryBeforeAdditions(terms, fits), before); assert.equal(entryBeforeAdditions(terms, () => false), undefined);
  const { env: _env, ...plain } = entry; assert.equal(entryBeforeAdditions({ ...terms, upstream: plain }, () => true), undefined);
});
