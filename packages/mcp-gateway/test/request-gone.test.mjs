import '../../../scripts/test-runner-only.mjs'; import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { IronTrellisError } from '@ramex-labs/irontrellis';
import { algorithmFor, GatewayError } from '../dist/data.js';
import { readDispatchRequest, retainDispatchRequest } from '../dist/dispatch-files.js';
import { reconcileFencedAdmission } from '../dist/operations.js';
import { setH2AwaitHook } from '../../core/test/support/seams-live.mjs';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';
/** A second copy of the gateway module stands for another process: what it did, the gateways of this process know only from the files and the history. */
const { createGateway: inAnotherProcess } = await import('../dist/gateway.js?another-process');

// With live anchoring the gateway keeps the request of a job before it signs the admission. So an admitted job without that file has lost files,
// and perhaps those of a sending too: its outcome is unknown, nothing is sent, and nothing is signed.
const run = g => g.run('create_incident_ticket', relayTitle), status = g => g.status('create_incident_ticket');
const RELAY = { relay: { expiresAfterMs: 60_000 } };
async function admitted(t, label, relay = false) {
  const f = await relayStorageFixture(t, { label }), overrides = relay ? RELAY : {};
  if (relay) { const operator = await f.installOperator(); await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: label }); }
  const first = await f.open(overrides, inAnotherProcess), waited = await run(first); assert.equal(waited.reason, 'DELAYED', JSON.stringify(waited));
  assert.ok(existsSync(f.requestPath()), 'the request was kept with the admission'); return { f, overrides, first };
}
function unknown(answer) {
  assert.equal(answer.status, 'OUTCOME_UNKNOWN', JSON.stringify(answer)); assert.equal(answer.dispatchPerformed, undefined, JSON.stringify(answer));
  assert.equal(answer.externalOutcome, 'NOT_PROVEN'); assert.doesNotMatch(JSON.stringify(answer), /NOT_STARTED|NOT_DISPATCHED|nothing was (sent|dispatched)/i);
}
const spoil = { 'is gone': path => rmSync(path), 'can not be read': path => writeFileSync(path, '{"version":', { mode: 0o600 }) };

for (const relay of [false, true]) for (const [how, change] of Object.entries(spoil))
  test(`RL1 ${relay ? 'with' : 'without'} a relay: an admitted job whose kept request ${how}: the outcome is unknown, nothing is sent and nothing is signed`, { timeout: 60_000 }, async t => {
    const { f, overrides, first } = await admitted(t, 'rl1', relay); await first.close(); f.persist(); change(f.requestPath());
    const g = await f.open(overrides), before = f.historyBytes(), answers = [status(g), await run(g), status(g), await run(g)];
    t.diagnostic(JSON.stringify(answers.map(a => [a.status, a.reason]))); for (const one of answers) unknown(one);
    assert.equal(f.countCalls(), 0); assert.deepEqual(f.historyBytes(), before, 'nothing is signed');
  });

test('RL2 sent by another process, its reply lost, and then every file of the job lost: one call, and no answer says that it was not sent', { timeout: 60_000 }, async t => {
  const { f, first } = await admitted(t, 'rl2'); f.persist(); const { attempt, report } = f.paths();
  setH2AwaitHook(name => { if (name === 'DISPATCH_START') writeFileSync(report, 'in the way', { mode: 0o600 }); });
  try { assert.equal((await run(first)).status, 'OUTCOME_UNKNOWN'); } finally { setH2AwaitHook(undefined); }
  assert.equal(f.countCalls(), 1); await first.close(); const kept = f.requestPath();
  for (const path of [attempt, report, kept, join(f.config.storage, 'barriers')]) rmSync(path, { recursive: true, force: true });
  const g = await f.open(), before = f.historyBytes(); for (const one of [status(g), await run(g), status(g)]) unknown(one);
  assert.equal(f.countCalls(), 1, 'one call, not two'); assert.deepEqual(f.historyBytes(), before);
});

test('RL3 the kept request is lost while the run is under way: the last look before the call sees it, and nothing is sent or signed', { timeout: 60_000 }, async t => {
  const { f, first } = await admitted(t, 'rl3'); await first.close(); f.persist(); const g = await f.open(), before = f.historyBytes(); let lost = 0, answer;
  setH2AwaitHook(name => { if (name === 'gateway/await-016' && lost++ === 0) rmSync(f.requestPath()); }); try { answer = await run(g); } finally { setH2AwaitHook(undefined); }
  assert.ok(lost > 0, 'SETUP: the run connected'); unknown(answer); assert.equal(f.countCalls(), 0); assert.deepEqual(f.historyBytes(), before, 'nothing is signed');
});

test('RL4 the history shows the reply: the answers stay as they are, also when every file of the job is lost', { timeout: 60_000 }, async t => {
  const { f, first } = await admitted(t, 'rl4'); f.persist(); assert.equal((await run(first)).status, 'RESPONSE_RETAINED'); await first.close(); const { attempt, report } = f.paths(), kept = f.requestPath();
  for (const path of [attempt, report, kept, join(f.config.storage, 'barriers')]) rmSync(path, { recursive: true, force: true });
  const g = await f.open(), shown = status(g); assert.deepEqual([shown.status, shown.reason], ['RECONCILIATION_ONLY', 'RECORDED_EVIDENCE'], JSON.stringify(shown));
  assert.notEqual((await run(g)).dispatchPerformed, true); assert.equal(f.countCalls(), 1);
});

test('RL5 the kept request is gone and the access is withdrawn or not current: the outcome is unknown and nothing is signed', { timeout: 60_000 }, async t => {
  const { f, first } = await admitted(t, 'rl5'); await first.close(); rmSync(f.requestPath()); const g = await f.open();
  unknown(await g.run('create_incident_ticket', relayTitle, { assertCurrent: () => { throw new GatewayError('ACCESS_NOT_CURRENT'); } }));
  await f.owner.revoke('write'); unknown(await run(g)); assert.equal(f.state().admissionLapses.has(f.operationId), false); assert.equal(f.countCalls(), 0);
});

test('RL6 the kept request is gone, and a step after a committed record finds a problem: the answer does not say that nothing was sent', { timeout: 60_000 }, async t => {
  const { f, first } = await admitted(t, 'rl6'); await first.close(); rmSync(f.requestPath()); const g = await f.open();
  const finding = new IronTrellisError('COMMITTED_WITH_FINDING', true, 'a later step found something', { committed: true, eventId: 'event:x', position: 7, step: 'the witness delivery', finding: { code: 'UNKNOWN' } });
  let answer, met = 0; setH2AwaitHook(name => { if (name === 'gateway/await-025') { met++; throw finding; } }); try { answer = await run(g); } finally { setH2AwaitHook(undefined); }
  assert.ok(met > 0); assert.equal(answer.status, 'COMMITTED_WITH_FINDING', JSON.stringify(answer)); assert.equal(answer.dispatchPerformed, undefined, JSON.stringify(answer)); assert.equal(f.countCalls(), 0);
});

test('RL7 the kept request is there: a job that waits stays not sent, other arguments are refused as before, and it is sent once when its report comes', { timeout: 60_000 }, async t => {
  const { f, first } = await admitted(t, 'rl7'); await first.close(); const g = await f.open(), shown = status(g), waits = await run(g);
  assert.equal(shown.dispatchPerformed, false, JSON.stringify(shown)); assert.equal(waits.reason, 'DELAYED', JSON.stringify(waits)); assert.equal(waits.dispatchPerformed, false);
  const other = await g.run('create_incident_ticket', { title: 'Another title' }); assert.deepEqual([other.status, other.reason], ['NOT_DISPATCHED', 'ADMISSION_MISMATCH'], JSON.stringify(other));
  f.persist(); assert.equal((await run(g)).status, 'RESPONSE_RETAINED'); assert.equal(f.countCalls(), 1);
});

const owner = (f, options) => reconcileFencedAdmission({ configFile: f.configFile, operationId: f.operationId, ...options }), CLOSE = { providerShowsNoCall: true };
const UNUSED = /A gateway that anchors won't use this permit while the kept request is missing/;
const LAPSED = 'NOT_DISPATCHED_AUTHORITY_LAPSED', WAYS_OUT = /this gateway can't send it, and a recovery permit doesn't change that.*looks at the provider first, once the provider has had its usual time to show a call\. If the call is there, or there is any doubt, put nothing back.*Only if the provider shows that the call isn't there, the owner can put the request file back, or end this agent session and close the job with .irontrellis-mcp-ops reconcile-fenced/;
/** An owner who does what the notice says, sentence by sentence, and nothing else. `shows` is what the provider says about the call. */
function follow(notice, shows, putBack) {
  let looked = false; for (const sentence of notice.split(/(?<=\.) (?=[A-Z])/)) {
    if (/looks at the provider/.test(sentence)) looked = true;
    const only = /^(Only )?[Ii]f .*?,(?= (put|the owner|leave))/.exec(sentence)?.[0] ?? '', applies = only === '' || looked && (/isn't there/.test(only) ? shows === 'NO_CALL' : shows !== 'NO_CALL');
    if (applies && /put the request file back/.test(sentence)) { putBack(); return 'PUT_BACK'; }
  }
  return 'LEFT';
}
for (const [who, close] of [
  ['the gateway, when the access is withdrawn while it waits in the run that admitted the job', async t => {
    const f = await relayStorageFixture(t, { label: 'rl8' }), g = await f.open(); let done; setH2AwaitHook(name => { if (name === 'gateway/await-018' && done === undefined) { done = f.owner.revoke('write'); return done; } });
    let answer; try { answer = await run(g); } finally { setH2AwaitHook(undefined); } assert.equal(answer.status, LAPSED, 'SETUP: ' + JSON.stringify(answer)); await g.close(); return f; }],
  ['the owner, on their word, with the session\'s key', async t => { const { f, first } = await admitted(t, 'rl8'); await first.close(); await owner(f, { allowPossibleSecondSend: true }); await f.owner.revoke('write'); assert.equal((await owner(f, CLOSE)).status, LAPSED); return f; }],
  ['the owner, on their word, with the owner\'s key', async t => { const { f, first } = await admitted(t, 'rl8'); await first.close(); await f.owner.revoke('write'); const key = f.config.keyFile, away = join(f.directory, 'session.key.away'); renameSync(key, away); assert.equal((await owner(f, CLOSE)).status, LAPSED); renameSync(away, key); return f; }],
]) test('RL8 the job was closed by ' + who + ', and then its kept request is lost: run says closed, as status does', { timeout: 60_000 }, async t => {
  const f = await close(t); assert.equal(f.state().admissionLapses.has(f.operationId), true, 'SETUP: closed'); t.diagnostic('signed by ' + JSON.stringify(f.state().events.at(-1).type));
  const g = await f.open(), kept = await run(g), before = f.historyBytes(); rmSync(f.requestPath()); const answers = [status(g), await run(g), status(g)]; t.diagnostic(JSON.stringify([kept, ...answers].map(a => [a.status, a.reason])));
  for (const one of answers) assert.equal(one.status, LAPSED, JSON.stringify(one)); assert.equal(f.countCalls(), 0); assert.deepEqual(f.historyBytes(), before, 'nothing is signed');
});

for (const when of ['before the run', 'while the run is under way']) test('RL9 the history goes back ' + when + ' and every file of the job is gone: no answer says that nothing was sent', { timeout: 60_000 }, async t => {
  const { f, first } = await admitted(t, 'rl9'); await first.close(); const g = await f.open(), whole = f.historyBytes(); let done = 0, answer; status(g);
  const back = () => { rmSync(f.requestPath()); writeFileSync(f.local.historyFile, whole.subarray(0, whole.lastIndexOf(10, whole.length - 2) + 1), { mode: 0o600 }); done++; };
  if (when === 'before the run') { back(); answer = await run(g); }
  else { setH2AwaitHook(name => { if (name === 'gateway/await-025' && done === 0) back(); }); try { answer = await run(g); } finally { setH2AwaitHook(undefined); } }
  t.diagnostic(JSON.stringify(answer)); assert.equal(done, 1, 'SETUP: the step was reached'); assert.equal(answer.reason, 'HISTORY_DIVERGED', JSON.stringify(answer)); unknown(answer); assert.equal(f.countCalls(), 0);
});

test('RL9 the history goes back and the kept request is still there: a job that only waited stays not sent', { timeout: 60_000 }, async t => {
  const { f, first } = await admitted(t, 'rl9k'); await first.close(); const g = await f.open(), whole = f.historyBytes();
  writeFileSync(f.local.historyFile, whole.subarray(0, whole.lastIndexOf(10, whole.length - 2) + 1), { mode: 0o600 });
  const answer = await run(g); assert.deepEqual([answer.status, answer.reason, answer.dispatchPerformed], ['NOT_DISPATCHED', 'HISTORY_DIVERGED', false], JSON.stringify(answer)); assert.equal(f.countCalls(), 0);
});

test('RL10 the kept request is gone and the provider shows no call: run and status name the look at the provider and then the two ways out, and both work', { timeout: 60_000 }, async t => {
  const { f, first } = await admitted(t, 'rl10'); await first.close(); f.persist(); const path = f.requestPath(), kept = readFileSync(path); rmSync(path);
  const g = await f.open(); let notice; for (const one of [status(g), await run(g)]) { unknown(one); notice = one.notice ?? ''; assert.match(notice, WAYS_OUT); assert.doesNotMatch(notice, /cannot be closed/); } await g.close();
  assert.equal(follow(notice, 'NO_CALL', () => writeFileSync(path, kept, { mode: 0o600 })), 'PUT_BACK'); const again = await f.open(); assert.equal((await run(again)).status, 'RESPONSE_RETAINED', 'the file is back'); assert.equal(f.countCalls(), 1);
  const other = await admitted(t, 'rl10c'); await other.first.close(); rmSync(other.f.requestPath()); await other.f.owner.advanceEpoch({ agent: 'worker', from: 1, to: 2 });
  assert.equal((await owner(other.f, CLOSE)).status, LAPSED, 'the session has ended and its key file is still there'); assert.equal(other.f.countCalls(), 0);
});

/** The call went out, its reply was lost, and then every file of the job; the owner has a copy of the request from before the call. */
async function sentAndLost(t, label) {
  const { f, first } = await admitted(t, label), path = f.requestPath(), copy = readFileSync(path); f.persist(); const { attempt, report } = f.paths();
  setH2AwaitHook(name => { if (name === 'DISPATCH_START') writeFileSync(report, 'in the way', { mode: 0o600 }); }); try { assert.equal((await run(first)).status, 'OUTCOME_UNKNOWN'); } finally { setH2AwaitHook(undefined); }
  assert.equal(f.countCalls(), 1); await first.close(); for (const lost of [attempt, report, path, join(f.config.storage, 'barriers')]) rmSync(lost, { recursive: true, force: true }); return { f, putBack: () => writeFileSync(path, copy, { mode: 0o600 }) };
}
for (const shows of ['CALL', 'CANNOT_TELL']) test('RL13 the call went out and every file of the job was lost, and the provider ' + (shows === 'CALL' ? 'shows the call' : 'can not tell') + ': an owner who follows the notice word for word sends nothing a second time', { timeout: 60_000 }, async t => {
  const { f, putBack } = await sentAndLost(t, 'rl13');
  for (let round = 0; round < 2; round++) { const g = await f.open(); for (const one of [status(g), await run(g)]) { unknown(one); assert.equal(follow(one.notice, shows, putBack), 'LEFT', one.notice); } await g.close(); }
  assert.equal(f.countCalls(), 1, 'one call, not two');
});
test('RL13 the limit, and why the look comes first: with the request file back a run sends such a job again without a permit', { timeout: 60_000 }, async t => {
  const { f, putBack } = await sentAndLost(t, 'rl13b'); putBack(); const g = await f.open(); assert.equal((await run(g)).status, 'RESPONSE_RETAINED'); assert.equal(f.countCalls(), 2);
});

test('RL14 the history goes back, the kept request is gone, and one with other arguments lies there: no answer says that nothing was sent', { timeout: 60_000 }, async t => {
  const { f, first } = await admitted(t, 'rl14'); await first.close(); const g = await f.open(), whole = f.historyBytes(), path = f.requestPath(), { version: _v, termsCommitment: _c, ...kept } = JSON.parse(readFileSync(path, 'utf8')); status(g);
  const algorithm = algorithmFor(f.local.domain), other = retainDispatchRequest(f.config.storage, { ...kept, terms: { ...kept.terms, arguments: { title: 'Another title' } } }, algorithm); rmSync(path);
  assert.doesNotThrow(() => readDispatchRequest(f.config.storage, f.operationId, other.termsCommitment, algorithm), 'SETUP: the other request is whole');
  writeFileSync(f.local.historyFile, whole.subarray(0, whole.lastIndexOf(10, whole.length - 2) + 1), { mode: 0o600 });
  const answer = await run(g); assert.equal(answer.reason, 'HISTORY_DIVERGED', JSON.stringify(answer)); unknown(answer); assert.equal(f.countCalls(), 0);
});

test('RL11 the kept request is gone and the owner gives a permit: a gateway with live anchoring sends nothing, one without it sends the job once, and a second run sends nothing', { timeout: 60_000 }, async t => {
  const { f, first } = await admitted(t, 'rl11'); await first.close(); f.persist(); rmSync(f.requestPath()); assert.doesNotMatch((await owner(f, { allowPossibleSecondSend: true })).notice, UNUSED, 'nothing here shows that anchoring was on');
  const g = await f.open(); for (const one of [status(g), await run(g)]) unknown(one); assert.equal(f.countCalls(), 0); await g.close();
  const off = await f.open({ anchoring: undefined }); assert.equal((await run(off)).status, 'RESPONSE_RETAINED'); assert.equal(f.countCalls(), 1);
  assert.notEqual((await run(off)).dispatchPerformed, true); assert.equal(f.countCalls(), 1, 'one yes, one send');
});

test('RL12 a barrier record shows that the job was under live anchoring: with its kept request gone the command says that such a gateway will not use the permit, with the request there it does not', { timeout: 60_000 }, async t => {
  const { f, first } = await admitted(t, 'rl12'); f.persist(); const { attempt, report } = f.paths(); setH2AwaitHook(name => { if (name === 'DISPATCH_START') writeFileSync(report, 'in the way', { mode: 0o600 }); });
  try { assert.equal((await run(first)).status, 'OUTCOME_UNKNOWN'); } finally { setH2AwaitHook(undefined); } await first.close(); rmSync(attempt); rmSync(report);
  const kept = await owner(f, { allowPossibleSecondSend: true }); assert.equal(kept.status, 'RECOVERY_PERMIT_ISSUED'); assert.doesNotMatch(kept.notice, UNUSED); rmSync(f.requestPath());
  const gone = await owner(f, { allowPossibleSecondSend: true }); assert.equal(gone.status, 'RECOVERY_PERMIT_RENEWED'); assert.match(gone.notice, UNUSED);
  const g = await f.open(); for (const one of [status(g), await run(g)]) unknown(one); assert.equal(f.countCalls(), 1, 'no second call');
});
