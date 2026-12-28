// AT-027(e)/G06: one real public Gateway, required loopback witness, native stdio upstream.
// Synthetic local anchoring reports; no VM/chain/provider qualification.
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { EVENT_TYPE_CODES } from '@ramex-labs/irontrellis';
import { createGateway } from '@ramex-labs/irontrellis-mcp-gateway';
import { H2_TRACE, STORE_CUT, h2Trace } from '../../core/test/support/seams-live.mjs';
import { startFakeWitness } from '../../core/test/helpers/fake-witness.mjs';
import { inWords, measured, stallOf } from '../../core/test/helpers/machine-time.mjs';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';

const relayCodes = [50, 51, 52];
const relayStepName = 'execution/gatewaySharedCoreForStore/relayStep/work:1';
const finalQueryName = 'gateway/witness-final-query';
const invokeName = 'execution/localExecutionWithHooks/run/coordinator.invoke:1';
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const json = value => JSON.stringify(value, (_key, v) => typeof v === 'bigint' ? `${v}` : v, 2) + '\n';

// A required witness answer can run out just before dispatch. The Gateway then asks the witness again and repeats V1 (seen under
// load on 23 December 2026). The second row makes that happen, by stopping this process for 1.1 seconds right before V1.
// The first call must be DELAYED. It is refused earlier when the witness answer gets older than 1,000 ms on the way, the wait at
// the barrier included. An old answer alone proves nothing about the machine: the measurement is invalid only when this run also
// measured a stall of the disk since the witness was asked, and that stall explains the whole overrun. An answer that gets old
// without one stays a finding, and so does any other wrong answer.
// A slow start of the upstream alone (900 ms more were tried) leaves the row green, and that is right: the answer runs out while the
// upstream starts, and the Gateway asks the witness again before it uses an answer. No answer older than 1,000 ms is used.
// The rule covers the first call only. A long disk call was tried at 80 places. At ten of them the row is red and not invalid, on
// purpose: the seven syncs of the setup after the witness was added and before the first call (the store refuses to read), and
// three syncs of the second call, the one that sends (it ends with OUTCOME_UNKNOWN).
// A first call that ran out of its answer says NOT_DISPATCHED: the Gateway asks the witness once more before it looks into the history
// (witness-unknown-outcome.test.mjs). OUTCOME_UNKNOWN is a finding here, also beside a stall.
// The normal figures are fixed: 451 calls while the first answer counts, which is up to the upstream's answer, and the most they
// took, 66 ms; 893 calls while a later one does, up to the end of the call, and the most they took, 87 ms.
// Source: 20 quiet runs, 10 on each of Node 22.23.5 and 24.19.0, local disk, 24 December 2026, in ms. First answer:
// 25 .. 28 27 29 29 29 25 30 66, then 30 25 26 29 24 33 28 25 30 38 (the second run printed only its later answer; the 66 was one
// slower round of the whole disk). Later answer: 83 85 79 86 84 87 77 74 74 84, then 81 78 71 75 80 75 70 71 73 71.
const ANSWER_COUNTS_MS = 1_000, FIRST_ANSWER_DISK = { calls: 451, ms: 66 }, LATER_ANSWER_DISK = { calls: 893, ms: 87 };
for (const renewed of [false, true]) test('AT-027 G06: required witness relay call has no relay work after V2 or inside final check' +
  (renewed ? ', and the witness answer is renewed once before dispatch' : ''), { timeout: 90_000 }, t => measured(t, async (t, m) => {
  // Twin-2 (Astra 20261212T233022Z): the output is kept for every run, including a failed one: a folder of its own under the
  // test's temp folder (never the fixture's directory, which its cleanup removes) unless AT027_G06_OUTPUT names one, made before
  // any assertion can throw, with a NOT_COMPLETED verdict until the end. Under the temp guard (with-tmp-guard.mjs) the run's
  // TMPDIR is removed at its end and anything left there fails the run, so the folder goes in IRONTRELLIS_CACHE_TMPDIR, the
  // temp folder the guard started in (meant to outlive runs).
  // Astra 20261213T001306Z: files from a reused path are never mixed in: a folder named by AT027_G06_OUTPUT must be absent or
  // empty (a gate gives each invocation a fresh, private one outside its own cleanup). The receipt binds the candidate this run
  // tested (the checkout's commit and tree, read here, independent of the historic pins below) and the run; on success and on
  // failure, MANIFEST.sha256 (written after the test, by an after hook) hashes every file the run left in the folder.
  const output = process.env.AT027_G06_OUTPUT === undefined
    ? mkdtempSync(join(realpathSync(process.env.IRONTRELLIS_CACHE_TMPDIR || tmpdir()), 'at027-g06-output-'))
    : resolve(process.env.AT027_G06_OUTPUT, ...(renewed ? ['renewed'] : []), ...(m.run === 1 ? [] : ['run-' + m.run]));
  mkdirSync(output, { recursive: true, mode: 0o700 });
  const reused = readdirSync(output);
  assert.deepEqual(reused, [], 'SETUP: AT027_G06_OUTPUT ' + output + ' is not empty; a run never mixes its files with an earlier run\'s');
  t.diagnostic('AT027_G06 output: ' + output);
  const gitOf = args => { try { return execFileSync('git', args, { cwd: new URL('.', import.meta.url), encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim(); } catch (error) { return 'unknown (' + (error?.code ?? error?.status ?? 'error') + ')'; } };
  const candidate = { commit: gitOf(['rev-parse', 'HEAD']), tree: gitOf(['rev-parse', 'HEAD^{tree}']), uncommitted: gitOf(['status', '--porcelain', '--', '..', '../../core']) };
  const run = { startedAt: new Date().toISOString(), pid: process.pid, node: process.version, platform: process.platform, arch: process.arch, output };
  writeFileSync(join(output, 'ASSERTIONS-01.json'), JSON.stringify({ verdict: 'NOT_COMPLETED', stage: 'setup', candidate, run }, null, 2) + '\n');
  t.after(() => {
    const names = readdirSync(output).filter(name => name !== 'MANIFEST.sha256').sort();
    writeFileSync(join(output, 'MANIFEST.sha256'), names.map(name => hash(readFileSync(join(output, name))) + '  ' + name + '\n').join(''));
  });
  assert.deepEqual(['RELAY_INTENT_RECORDED', 'RELAY_RESULT_RECORDED', 'RELAY_COMPENSATION_RECORDED'].map(type => EVENT_TYPE_CODES.get(type)), relayCodes);
  assert.equal(import.meta.resolve('@ramex-labs/irontrellis'), new URL('../../core/dist/index.js', import.meta.url).href);
  assert.equal(import.meta.resolve('@ramex-labs/irontrellis-mcp-gateway'), new URL('../dist/index.js', import.meta.url).href);

  let gateway, witness, fixture, stopped = false;
  const oldRecord = H2_TRACE.record, oldCut = Object.getOwnPropertyDescriptor(STORE_CUT, 'hook');
  // Registered before fixture cleanup: close every Gateway while H and witness still exist.
  t.after(async () => {
    H2_TRACE.record = oldRecord;
    if (oldCut === undefined) delete STORE_CUT.hook;
    else Object.defineProperty(STORE_CUT, 'hook', oldCut);
    await gateway?.close();
  });
  fixture = await relayStorageFixture(t, { label: 'at027-g06-required-witness-v2' });
  const f = fixture;
  const operator = await f.installOperator();
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'AT027-G06' });
  witness = await startFakeWitness({ name: 'AT027-G06-required-local-witness' });
  f.addCleanup(() => witness.close());
  assert.equal(new URL(witness.url).hostname, '127.0.0.1');
  const witnessPolicy = { mode: 'sync', requireOnOpen: true, cacheMs: 0 };
  await f.owner.addWitness({ url: witness.url, verifierKey: witness.verifierKey }, witnessPolicy);

  let phase = 'OPEN', sequence = 0, callResult, firstResult, intentCallState, verdict = 'NOT_COMPLETED', assertions;
  const trace = [], observerErrors = [], appended = [];
  // When the witness was last asked, and how old that answer was at each step of the first call.
  let askedAt = performance.now();
  const answers = []; // one entry for each time the witness was asked: how old that answer got, and where
  const noteRequest = witness.state.requests.push;
  witness.state.requests.push = function (...items) { askedAt = performance.now(); if (phase === 'INTENT_CALL') answers.push({ from: askedAt, to: askedAt, at: 'WITNESS_ASKED', normal: answers.length === 0 ? FIRST_ANSWER_DISK : LATER_ANSWER_DISK }); return noteRequest.apply(this, items); };
  const mark = entry => {
    const witnessAnswerAgeMs = Math.round(performance.now() - askedAt);
    if (phase === 'INTENT_CALL' && answers.length > 0) Object.assign(answers.at(-1), { to: performance.now(), at: entry.name ?? entry.kind });
    trace.push({ sequence: ++sequence, phase, witnessRequestCount: witness.state.requests.length, witnessAnswerAgeMs, ...entry });
  };
  const parseH = () => {
    const bytes = f.historyBytes();
    const lines = bytes.toString('utf8').trimEnd().split('\n').filter(Boolean).map(JSON.parse);
    const rows = lines.map((line, position) => ({ position, eventId: line.event.id,
      type: line.event.type, projectionTypeCode: EVENT_TYPE_CODES.get(line.event.type), recordHash: line.recordHash }));
    return { bytes, rows };
  };
  const initial = parseH();
  let seenRows = initial.rows.length;
  writeFileSync(join(output, 'history-before-gateway.jsonl'), initial.bytes);
  H2_TRACE.record = entry => {
    oldRecord(entry);
    mark({ source: 'H2_TRACE', ...entry });
    if (renewed && !stopped && phase === 'HEALTHY_CALL' && entry.kind === 'AWAIT' && entry.name === invokeName) {
      stopped = true;
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1_100);
    }
    // This existing production await marker immediately encloses actual Core relay work.
    if (entry.kind === 'AWAIT' && entry.name === relayStepName)
      mark({ source: 'derived-existing-H2-marker', kind: 'RELAY_STEP_ENTRY', name: relayStepName });
  };
  STORE_CUT.hook = name => {
    try {
      mark({ source: 'STORE_CUT', kind: 'STORE_CUT', name });
      if (name !== 'line-appended') return;
      const snapshot = parseH();
      const added = snapshot.rows.slice(seenRows);
      seenRows = snapshot.rows.length;
      const entry = { source: 'STORE_CUT/physical-H-read', kind: 'HISTORY_APPEND',
        cut: name, historyBytes: snapshot.bytes.length, historySha256: hash(snapshot.bytes), rows: added };
      mark(entry);
      for (const row of added) appended.push({ traceSequence: sequence, phase, ...row });
    } catch (error) {
      observerErrors.push({ name, message: String(error?.stack ?? error) });
    }
  };
  h2Trace.length = 0;
  try {
    const baselineRequests = witness.state.requests.length;
    gateway = await createGateway({ ...f.config, local: f.local, connectorSigner: f.connectorSigner,
      anchoring: f.anchoring, relay: { expiresAfterMs: 60_000 } });
    mark({ kind: 'TEST_GATEWAY_OPEN', baselineRequests });
    phase = 'INTENT_CALL'; mark({ kind: 'TEST_RUN_BEGIN' });
    firstResult = await gateway.run('create_incident_ticket', relayTitle);
    mark({ kind: 'TEST_RUN_RETURN', result: firstResult });
    // Twin-2 (Astra 20261212T233022Z): the upstream call count and the attempt state, recorded (in the trace and in a file of
    // their own) BEFORE the result's reason is asserted, so a failure there still names what happened.
    intentCallState = { result: firstResult, nativeUpstreamCalls: f.countCalls(), attemptExists: existsSync(f.paths().attempt),
      barrierExists: existsSync(f.paths().barrier), witnessRequestCount: witness.state.requests.length };
    mark({ kind: 'TEST_INTENT_CALL_STATE', ...intentCallState });
    writeFileSync(join(output, 'intent-call-state.json'), json(intentCallState));
    // A refused call asks the witness once more at its end, so the answer that ran out is one of the last two.
    const aged = answers.map(a => ({ ...a, ms: Math.round(a.to - a.from), disk: m.disk.between(a.from, a.to) }));
    const oldest = aged.slice(-2).reduce((a, b) => (b.ms > a.ms ? b : a)), disk = oldest.disk;
    t.diagnostic('first call: ' + firstResult.status + ' ' + firstResult.reason + '; ' + aged.map((a, i) => 'witness answer ' + (i + 1) + ' got ' + a.ms + ' ms old, at ' + a.at + ', and since it was asked for ' + inWords(a.disk)).join('; '));
    m.invalidIf(() => oldest.ms > ANSWER_COUNTS_MS && oldest.ms - stallOf(disk, oldest.normal) <= ANSWER_COUNTS_MS && firstResult.status === 'NOT_DISPATCHED' && firstResult.reason !== 'DELAYED' &&
      intentCallState.nativeUpstreamCalls === 0 && !intentCallState.attemptExists
      ? 'a witness answer counts for 1,000 ms, and it was ' + oldest.ms + ' ms old at ' + oldest.at + '; since it was asked for, ' + inWords(disk) + '; the call was answered ' + firstResult.status + ' ' + firstResult.reason : undefined);
    assert.equal(firstResult.status, 'NOT_DISPATCHED', json(intentCallState));
    assert.equal(firstResult.reason, 'DELAYED', json(intentCallState));
    assert.equal(intentCallState.nativeUpstreamCalls, 0, json(intentCallState));
    assert.equal(intentCallState.attemptExists, false, json(intentCallState));
    m.invalidIf(() => undefined);
    writeFileSync(join(output, 'history-after-intent.jsonl'), f.historyBytes());

    phase = 'OFFLINE_REPORT';
    const report = f.persist();
    mark({ kind: 'TEST_OFFLINE_REPORT_PERSISTED', reportDigest: report.reportDigest });
    writeFileSync(join(output, 'offline-report.json'), report.canonicalText);
    phase = 'HEALTHY_CALL';
    const healthyStart = trace.length, healthyWitnessBaseline = witness.state.requests.length;
    mark({ kind: 'TEST_RUN_BEGIN' });
    callResult = await gateway.run('create_incident_ticket', relayTitle);
    mark({ kind: 'TEST_RUN_RETURN', result: callResult });
    const call = trace.slice(healthyStart);
    assert.equal(callResult.status, 'RESPONSE_RETAINED', json(callResult));
    assert.equal(f.countCalls(), 1, 'U1: exactly one native tickets upstream call');
    assert.equal(existsSync(f.paths().attempt), true, 'the real attempt file exists');
    assert.equal(existsSync(f.paths().barrier), true, 'the actual barrier exists');
    assert.ok(witness.state.registrations >= 1, 'required witness registered real signed history');
    assert.ok(witness.state.statements.length > 0, 'witness received real signed head statements');
    assert.ok(witness.state.requests.length > healthyWitnessBaseline, 'healthy relay call actually used required witness HTTP');
    assert.ok(witness.state.requests.some(path => path.startsWith('POST ') && path.endsWith('/heads')));
    assert.equal(observerErrors.length, 0, json(observerErrors));

    const state = f.state(), rows = parseH().rows;
    const selectedRelay = state.events.map((event, position) => ({ event, position }))
      .filter(({ event }) => relayCodes.includes(EVENT_TYPE_CODES.get(event.type)) && event.data.intentId === f.operationId);
    assert.deepEqual(selectedRelay.map(({ event }) => EVENT_TYPE_CODES.get(event.type)), [50, 51]);
    for (const { event, position } of selectedRelay) {
      const observed = appended.filter(row => row.eventId === event.id && row.position === position);
      assert.equal(observed.length, 1, 'every actual relay append was physically observed exactly once');
      assert.equal(rows[position].eventId, event.id);
      assert.equal(observed[0].projectionTypeCode, EVENT_TYPE_CODES.get(event.type));
    }
    assert.equal(state.events.filter(event => event.type === 'TRANSACTION_INTENT_CONSUMED' && event.data.intentId === f.operationId).length, 1);
    const consumed = state.events.find(event => event.type === 'TRANSACTION_INTENT_CONSUMED' && event.data.intentId === f.operationId);
    assert.ok(appended.some(row => row.eventId === consumed.id), 'physical consumption append observed');

    const v1 = call.filter(entry => entry.kind === 'VALIDATE' && entry.name === 'V1');
    const v2 = call.filter(entry => entry.kind === 'VALIDATE' && entry.name === 'V2');
    const starts = call.filter(entry => entry.kind === 'DISPATCH_START');
    assert.equal(starts.length, 1, 'exactly one dispatch start'); assert.equal(v2.length, 1);
    assert.equal(call.filter(entry => entry.kind === 'OUTCOME_APPEND').length, 1, 'exactly one recorded outcome');
    // One V1. A second one only directly after a renewal of the witness answer that reached the witness, never a third.
    if (renewed || v1.length !== 1) {
      assert.equal(v1.length, 2, 'one V1, or two around one renewal');
      const between = call.slice(call.indexOf(v1[0]) + 1, call.indexOf(v1[1]));
      assert.deepEqual(between.map(entry => entry.kind === 'AWAIT' ? entry.name : entry.kind), ['UNLOCK', 'witness/renew-read', 'LOCK'], 'a second V1 follows a renewal directly');
      assert.ok(v1[1].witnessRequestCount > v1[0].witnessRequestCount, 'the renewal asked the witness');
    }
    assert.ok(starts[0].sequence > v1.at(-1).sequence && starts[0].sequence < v2[0].sequence, 'the dispatch starts after the last V1 and before V2');
    assert.ok(call.some(entry => entry.kind === 'RELAY_STEP_ENTRY'), 'actual ANCHORED Core relay step observed before V1/V2');
    assert.ok(call.some(entry => entry.kind === 'AWAIT' && entry.name === 'gateway/relay-await-003'));
    const afterV2 = call.filter(entry => entry.sequence >= v2[0].sequence);
    const forbidden = entries => entries.filter(entry =>
      entry.kind === 'AWAIT' && /relay/i.test(entry.name ?? '') || entry.kind === 'RELAY_STEP_ENTRY' ||
      entry.kind === 'HISTORY_APPEND' && entry.rows.some(row => relayCodes.includes(row.projectionTypeCode)));
    assert.deepEqual(forbidden(afterV2), [], 'no relay await/step/type50-52 append after V2 begins, through public run return');
    const v2End = call.find(entry => entry.sequence > v2[0].sequence && entry.kind === 'UNLOCK');
    assert.ok(v2End, 'V2 lock interval has explicit UNLOCK');
    assert.ok(appended.some(row => row.eventId === consumed.id && row.traceSequence > v2[0].sequence && row.traceSequence < v2End.sequence));
    assert.ok(call.some(entry => entry.kind === 'OUTCOME_APPEND' && entry.sequence > v2[0].sequence && entry.sequence < v2End.sequence));

    const finalStarts = call.filter(entry => entry.kind === 'AWAIT' && entry.name === finalQueryName);
    assert.equal(finalStarts.length, 1, 'required witnessed final-query path actually entered');
    const finalBegin = finalStarts[0];
    assert.ok(finalBegin.sequence > v2End.sequence);
    const finalValidation = call.find(entry => entry.sequence > finalBegin.sequence && entry.kind === 'VALIDATE' && entry.name === 'QUERY');
    assert.ok(finalValidation, 'final witnessed answer used full QUERY validation');
    const finalEnd = call.find(entry => entry.sequence > finalValidation.sequence && entry.kind === 'UNLOCK');
    assert.ok(finalEnd, 'final QUERY interval has explicit UNLOCK');
    const finalInterval = call.filter(entry => entry.sequence >= finalBegin.sequence && entry.sequence <= finalEnd.sequence);
    assert.deepEqual(forbidden(finalInterval), [], 'no relay await/step/type50-52 append inside final witnessed check');
    assert.equal(finalInterval.filter(entry => entry.kind === 'HISTORY_APPEND').length, 0, 'final witnessed check is read-only');
    assert.equal(finalInterval.filter(entry => entry.kind === 'CHEAP_CHECK').length, 0, 'final answer does not use cheap validation');
    assert.ok(call.at(-1).sequence > finalEnd.sequence && call.at(-1).kind === 'TEST_RUN_RETURN');
    assertions = {
      firstResult, callResult, operationId: f.operationId, nativeUpstreamCalls: f.countCalls(),
      attempt: f.paths().attempt, barrier: f.paths().barrier, witnessPolicy,
      witnessRegistrations: witness.state.registrations, baselineRequests, healthyWitnessBaseline,
      finalWitnessRequestCount: witness.state.requests.length,
      relayTypeCodes: selectedRelay.map(({ event, position }) => ({ type: event.type, projectionTypeCode: EVENT_TYPE_CODES.get(event.type), eventId: event.id, position })),
      v1Begin: v1[0].sequence, v1Renewed: v1[1]?.sequence, v2Interval: [v2[0].sequence, v2End.sequence],
      finalCheckInterval: [finalBegin.sequence, finalEnd.sequence], finalQueryValidation: finalValidation.sequence,
      callReturnSequence: call.at(-1).sequence, afterV2Forbidden: forbidden(afterV2), finalCheckForbidden: forbidden(finalInterval),
      consumption: { eventId: consumed.id, position: rows.findIndex(row => row.eventId === consumed.id), projectionTypeCode: EVENT_TYPE_CODES.get(consumed.type) },
      traceDomain: 'HEALTHY_CALL from public Gateway.run entry through its resolved return; V2 interval is VALIDATE V2 through paired next UNLOCK; final check is gateway/witness-final-query entry through full QUERY UNLOCK.',
      stepOracle: 'RELAY_STEP_ENTRY derives solely from existing actual relayStep/work await marker (execution.ts), not a new production seam.',
    };
    verdict = 'PASS';
  } finally {
    writeFileSync(join(output, 'ordered-trace.jsonl'), trace.map(entry => JSON.stringify(entry)).join('\n') + '\n');
    writeFileSync(join(output, 'h2-trace-original.json'), json(h2Trace));
    writeFileSync(join(output, 'typed-physical-appends.json'), json(appended));
    writeFileSync(join(output, 'observer-errors.json'), json(observerErrors));
    writeFileSync(join(output, 'history-final.jsonl'), f.historyBytes());
    writeFileSync(join(output, 'witness-observation.json'), json({ url: witness.url, verifierKey: witness.verifierKey,
      policyRequested: witnessPolicy, registrations: witness.state.registrations,
      requests: witness.state.requests, signedStatements: witness.state.statements }));
    writeFileSync(join(output, 'ASSERTIONS-01.json'), json({ verdict, phase, candidate, run, assertions, firstResult, intentCallState, callResult,
      sourcePin: '9ebb6328c2aa0d063a4079ff61b979d68227a2b1', productPin: '8a29fff89085c61671668029f9d9660e3ae06a32' }));
  }
}));
