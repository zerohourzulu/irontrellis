// Literal native r4 AT067/070 command windows. Offline reports are synthetic
// finality fixtures; no VM, chain-finality, or historical base parity claim.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalEncode } from '@ramex-labs/irontrellis';
import { h2Trace, setH2AwaitHook } from '../../core/test/support/seams-live.mjs';
import { createGateway } from '../dist/gateway.js';
import { encodeAnchorVerifyReport } from '../dist/anchor-profile/index.js';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';

const PRE_V1 = 'execution/localExecutionWithHooks/run/coordinator.invoke:';
const POLL = 'anchor-barrier/await-002', WAIT = 'gateway/await-018';
const relayTypes = new Set(['RELAY_INTENT_RECORDED', 'RELAY_RESULT_RECORDED', 'RELAY_COMPENSATION_RECORDED']);
const relayRows = f => f.state().events.filter(e => relayTypes.has(e.type) && e.data.intentId === f.operationId);
const rowKind = e => e.type === 'RELAY_INTENT_RECORDED' ? 'INTENT' : e.data.kind;
const countAwait = (trace, name) => trace.filter(e => e.kind === 'AWAIT' && e.name === name).length;

function barriers(f) {
  const root = join(f.config.storage, 'barriers'), files = [];
  const visit = (directory, relative = '') => {
    if (!existsSync(directory)) return;
    for (const entry of readdirSync(directory, { withFileTypes: true })) {
      const name = join(relative, entry.name), path = join(directory, entry.name);
      if (entry.isDirectory()) visit(path, name); else files.push({ name, bytes: readFileSync(path, 'utf8') });
    }
  };
  visit(root); return files;
}
function facts(f) {
  const state = f.state();
  return { head: state.head, operationId: f.operationId, rows: relayRows(f),
    admissionCount: state.events.filter(e => e.type === 'TRANSACTION_INTENT_ADMITTED' && e.data.intentId === f.operationId).length,
    U: f.countCalls(), A: existsSync(f.paths().attempt), barriers: barriers(f) };
}
function noSend(f) { assert.equal(f.countCalls(), 0); assert.equal(existsSync(f.paths().attempt), false); assert.deepEqual(barriers(f), []); }
function refused(answer, reason) { assert.equal(answer.status, 'NOT_DISPATCHED', JSON.stringify(answer)); assert.equal(answer.reason, reason, JSON.stringify(answer)); }

async function fixture(t, id) {
  const handles = [], pending = [], releases = [], ledger = { id, nativeOnly: true, commands: [], phases: [], reports: [] };
  let f;
  h2Trace.length = 0;
  t.after(async () => {
    releases.forEach(release => release()); setH2AwaitHook(undefined);
    await Promise.allSettled(pending);
    try {
      if (f) {
        ledger.final = facts(f);
        const directory = process.env.RELAY_WINDOWS_EVIDENCE;
        if (directory) {
          mkdirSync(directory, { recursive: true });
          writeFileSync(join(directory, `${id}.json`), JSON.stringify(ledger, null, 2) + '\n');
          writeFileSync(join(directory, `${id}.history.jsonl`), f.historyBytes());
          const provider = join(dirname(f.local.historyFile), 'tickets.calls.jsonl');
          if (existsSync(provider)) writeFileSync(join(directory, `${id}.provider.original`), readFileSync(provider));
          if (existsSync(f.paths().attempt)) writeFileSync(join(directory, `${id}.attempt.original`), readFileSync(f.paths().attempt));
          for (let i = 0; i < ledger.final.barriers.length; i++)
            writeFileSync(join(directory, `${id}.barrier-${i}.original`), ledger.final.barriers[i].bytes);
        }
        console.log(JSON.stringify({ id, rows: ledger.final.rows.map(rowKind), U: ledger.final.U,
          A: ledger.final.A, barrierCount: ledger.final.barriers.length,
          answers: ledger.phases.filter(p => p.answer !== undefined).map(p => ({ label: p.label, answer: p.answer })) }));
      }
    } finally { for (const handle of handles) await handle.close(); }
  });
  f = await relayStorageFixture(t, { label: id });
  const operator = await f.installOperator();
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: id });
  const open = async (waitMs = 0) => {
    const handle = await createGateway({ ...f.config, local: f.local, connectorSigner: f.connectorSigner,
      anchoring: { ...f.anchoring, waitMs, pollMs: 5 }, relay: { expiresAfterMs: 60_000 } });
    handles.push(handle); return handle;
  };
  const checkpoint = (label, start = h2Trace.length, extra = {}) => {
    const phase = { label, ...facts(f), trace: h2Trace.slice(start), ...extra };
    ledger.phases.push(phase); return phase;
  };
  const run = (handle, label) => {
    const start = h2Trace.length;
    const running = handle.run('create_incident_ticket', relayTitle).then(answer => {
      checkpoint(label, start, { answer }); return answer;
    });
    pending.push(running); return running;
  };
  const persist = () => {
    const report = f.report(), encoded = encodeAnchorVerifyReport(canonicalEncode(report));
    const path = join(f.anchoring.reportDirectory, `${encoded.reportDigest.slice(2)}.json`);
    if (existsSync(path)) assert.equal(readFileSync(path, 'utf8'), encoded.canonicalText);
    else f.persist(report);
    ledger.reports.push({ report, reportDigest: encoded.reportDigest, canonicalText: encoded.canonicalText });
    return encoded;
  };
  const park = async (handle, label, matches, other = () => {}) => {
    const entered = Promise.withResolvers(), release = Promise.withResolvers(); releases.push(release.resolve);
    let parked = false;
    setH2AwaitHook(name => {
      other(name);
      if (!parked && matches(name)) { parked = true; entered.resolve(); return release.promise; }
    });
    const running = run(handle, label);
    try { await Promise.race([entered.promise, running.then(answer => assert.fail(`run settled before ${label}: ${JSON.stringify(answer)}`))]); }
    finally { setH2AwaitHook(undefined); }
    return { running, release: release.resolve };
  };
  const command = (kind, commandId) => {
    const name = { CANCELLED: 'relay-cancel', HELD: 'relay-hold', RELEASED: 'relay-release' }[kind];
    const argv = [fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url)), name, '--config', f.configFile,
      '--operation', f.operationId, '--command-id', commandId, '--reason', 'operator',
      '--operator-session', operator.session, '--operator-key', operator.keyFile];
    const child = spawnSync(process.execPath, argv, { encoding: 'utf8', timeout: 10_000 });
    ledger.commands.push({ command: name, argv, status: child.status, signal: child.signal, stdout: child.stdout, stderr: child.stderr,
      ...(child.error ? { error: { code: child.error.code, message: child.error.message } } : {}) });
    assert.equal(child.status, 0, child.stderr + child.stdout);
    const answer = JSON.parse(child.stdout); assert.equal(answer.status, 'RECORDED', JSON.stringify(answer));
    assert.equal(answer.written, true, JSON.stringify(answer)); return answer;
  };
  return { f, ledger, open, run, persist, park, command, checkpoint };
}

test('AT067 native: actual cancel after ANCHORED before V1 refuses parked run and two later calls', { timeout: 30_000 }, async t => {
  const c = await fixture(t, 'AT067'), gateway = await c.open();
  const parked = await c.park(gateway, 'parked-pre-V1', name => name.startsWith(PRE_V1), name => { if (name === WAIT) c.persist(); });
  assert.deepEqual(relayRows(c.f).map(rowKind), ['INTENT', 'ANCHORED']); noSend(c.f);
  c.checkpoint('ANCHORED-before-V1');
  c.command('CANCELLED', 'cancel:pre-v1');
  assert.deepEqual(relayRows(c.f).map(rowKind), ['INTENT', 'ANCHORED', 'CANCELLED']); noSend(c.f);
  const resumeStart = h2Trace.length;
  parked.release(); refused(await parked.running, 'RELAY_CANCELLED');
  const resumedTrace = h2Trace.slice(resumeStart);
  c.ledger.preV1 = { resumedTrace, V1Validations: resumedTrace.filter(e => e.kind === 'VALIDATE' && e.name === 'V1').length,
    dispatchStarts: resumedTrace.filter(e => e.kind === 'DISPATCH_START').length };
  assert.ok(resumedTrace.some(e => e.kind === 'VALIDATE' && e.name === 'V1'), 'the actual V1 boundary validated the post-cancel history');
  assert.equal(resumedTrace.some(e => e.kind === 'DISPATCH_START'), false);
  refused(await c.run(gateway, 'later-call-1'), 'RELAY_CANCELLED');
  refused(await c.run(gateway, 'later-call-2'), 'RELAY_CANCELLED');
  assert.deepEqual(relayRows(c.f).map(rowKind), ['INTENT', 'ANCHORED', 'CANCELLED']); noSend(c.f);
  assert.equal(c.f.state().intentAdmissions.size, 1);
});

test('AT070 native: hold inside R3 survives report return, other handle, and restart; release sends once', { timeout: 30_000 }, async t => {
  const c = await fixture(t, 'AT070'), waitMs = 10_000;
  const a = await c.open(waitMs), b = await c.open(waitMs);
  const waitingAt = performance.now();
  const parked = await c.park(a, 'A-held-after-R3-report', name => name === POLL);
  const beforeReportNames = readdirSync(c.f.anchoring.reportDirectory);
  c.ledger.beforeReportNames = beforeReportNames;
  assert.equal(beforeReportNames.filter(name => /^[0-9a-f]{64}\.json$/.test(name)).length, 0,
    'A is inside the actual no-report polling wait; trust-root.json is directory metadata');
  assert.deepEqual(relayRows(c.f).map(rowKind), ['INTENT']); noSend(c.f);
  const pendingHead = c.f.state().head;
  c.checkpoint('A-inside-R3-no-report'); c.command('HELD', 'hold:inside-r3');
  assert.equal(c.f.state().relays.get(c.f.operationId).held, true);
  const report = c.persist();
  assert.ok(c.ledger.reports.at(-1).report.statement.head.position > pendingHead.position, 'the offered report covers the newly recorded hold');
  c.checkpoint('held-report-offered', h2Trace.length, { reportDigest: report.reportDigest });
  parked.release(); refused(await parked.running, 'RELAY_HELD');
  const elapsedMs = performance.now() - waitingAt;
  assert.ok(elapsedMs < waitMs, 'the wait completed before its timeout');
  const first = c.ledger.phases.find(p => p.label === 'A-held-after-R3-report');
  c.ledger.r3 = { waitMs, elapsedMs, waitAwaits: countAwait(first.trace, WAIT), pollAwaits: countAwait(first.trace, POLL),
    anchorWriteAwaits: countAwait(first.trace, 'gateway/relay-await-003'), offeredReportDigest: report.reportDigest };
  assert.equal(countAwait(first.trace, WAIT), 1);
  assert.equal(countAwait(first.trace, POLL), 1, 'the first post-hold poll selected the offered report, without another sleep');
  assert.equal(countAwait(first.trace, 'gateway/relay-await-003'), 0, 'R4 held reread refused before requesting an ANCHORED write');
  assert.deepEqual(relayRows(c.f).map(rowKind), ['INTENT', 'HELD']); noSend(c.f);
  refused(await c.run(b, 'B-held-no-wait'), 'RELAY_HELD');
  const second = c.ledger.phases.find(p => p.label === 'B-held-no-wait');
  assert.equal(countAwait(second.trace, WAIT), 0); assert.equal(countAwait(second.trace, POLL), 0); noSend(c.f);
  await a.close(); await b.close();
  const restarted = await c.open(waitMs), queue = restarted.relayQueue();
  c.checkpoint('restart-queue', h2Trace.length, { queue });
  assert.equal(queue.rows.length, 1); assert.equal(queue.rows[0].held, true); assert.equal(queue.rows[0].reasonCode, 'HELD');
  refused(await c.run(restarted, 'restart-held-no-wait'), 'RELAY_HELD');
  const afterRestart = c.ledger.phases.find(p => p.label === 'restart-held-no-wait');
  assert.equal(countAwait(afterRestart.trace, WAIT), 0); assert.equal(countAwait(afterRestart.trace, POLL), 0); noSend(c.f);
  c.command('RELEASED', 'release:after-restart');
  const sent = await c.run(restarted, 'released-final-send');
  assert.equal(sent.status, 'RESPONSE_RETAINED', JSON.stringify(sent)); assert.equal(sent.dispatchPerformed, true);
  assert.deepEqual(relayRows(c.f).map(rowKind), ['INTENT', 'HELD', 'RELEASED', 'ANCHORED']);
  assert.equal(c.f.countCalls(), 1); assert.equal(existsSync(c.f.paths().attempt), true); assert.equal(barriers(c.f).length, 1);
  assert.equal(c.f.state().intentAdmissions.size, 1);
});
