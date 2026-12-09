// Accepted E07 correction regression; original characterization source/log are retained.
// Real per-call Gateway, ordinary signed rows, synthetic local anchoring report.
// No product instrumentation, writer substitution, or fabricated replay state.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { createGateway } from '../dist/gateway.js';
import { checkStorageGeneration } from '../dist/storage-generation.js';
import { h2AwaitHook, h2Trace, setH2AwaitHook } from '../../core/test/support/seams-live.mjs';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';

const digest = value => createHash('sha256').update(value).digest('hex');
const WAIT = 'gateway/await-018';
const EXPIRE = 'gateway/relay-await-002';
const relayEvents = (f, id) => f.state().events.filter(event => event.type.startsWith('RELAY_') && event.data.intentId === id);

for (const lossPhase of ['before-expiry', 'during-sign']) test(`E07: real per-call request-only loss ${lossPhase} yields unknown after own expiry refusal`, { timeout: 60_000 }, async t => {
  const output = process.env.RELAY_REQUEST_EXPIRY_EVIDENCE === undefined ? undefined : join(process.env.RELAY_REQUEST_EXPIRY_EVIDENCE, lossPhase);
  const ledger = { scope: 'Native request-only expiry characterization; not wholeAT081/VM or an acceptance verdict.',
    observationLimit: 'Private host error and Base safelyAbsent are source-correlated, not directly instrumented.', snapshots: [], phase: 'setup' };
  const handles = new Set(), previous = h2AwaitHook;
  let f, signs = 0, removed, removedBytes, positiveWaits = 0, faultWaits = 0, loseRequest, lossInjections = 0;
  const save = (name, bytes) => {
    if (output === undefined) return;
    mkdirSync(output, { recursive: true }); writeFileSync(join(output, name), bytes);
  };
  const json = (name, value) => save(name, JSON.stringify(value, null, 2) + '\n');
  const calls = () => f.countCalls();
  const snapshot = (label, id) => {
    const state = f.state(), history = f.historyBytes(), paths = id === undefined ? undefined : f.paths(id);
    const item = { label, signs, providerCalls: calls(), historyBytes: history.length, historySha256: digest(history),
      historyRows: state.events.length, head: state.head, ...(id === undefined ? {} : { operationId: id,
        requestPresent: existsSync(f.requestPath(id)), attemptPresent: existsSync(paths.attempt),
        relay: state.relays.get(id) ?? null, admission: state.intentAdmissions.get(id) ?? null,
        consumption: state.intentConsumptions.get(id) ?? null }) };
    ledger.snapshots.push(item); save(`${label}.history.jsonl`, history); return item;
  };
  // Registered before fixture cleanup so child transports are closed and raw
  // evidence is retained before the fixture removes synthetic keys/configs.
  t.after(async () => {
    setH2AwaitHook(previous);
    try {
      for (const g of handles) await g.close();
      if (f !== undefined) {
        if (removed !== undefined && removedBytes !== undefined && !existsSync(removed)) writeFileSync(removed, removedBytes, { mode: 0o600, flag: 'wx' });
        await f.owner.flush(); snapshot('final', ledger.operationId);
        // Demo's provider directory is f.directory/case; use the retained base
        // directory rather than copying any key/config file.
        const actual = join(f.config.upstreams.find(server => server.id === 'tickets').args[1], 'tickets.calls.jsonl');
        if (output !== undefined && existsSync(actual)) copyFileSync(actual, join(output, 'provider.calls.jsonl'));
      }
    } finally { ledger.trace = h2Trace; json('observation.json', ledger); }
  });

  f = await relayStorageFixture(t, { label: 'request-expiry-characterization' });
  const operator = await f.installOperator();
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'request-expiry-characterization' });
  let clock = Math.max(Date.now(), f.state().head.canonicalTime) + 1;
  f.local.now = () => clock;
  const { operations, ...baseConfig } = f.config;
  const ticket = operations.find(job => job.name === 'create_incident_ticket'); assert.ok(ticket);
  const tool = { name: ticket.name, upstream: ticket.upstream, tool: ticket.tool, resource: ticket.resource, approval: ticket.approval };
  const connectorSigner = { session: f.connectorSigner.session, signHash(hash) { signs++; return f.connectorSigner.signHash(hash); } };
  const gateway = await createGateway({ ...baseConfig, mode: 'per-call', tools: [tool], recordCalls: true,
    role: 'analyst', tenure: 'shift:1', local: f.local, connectorSigner, anchoring: f.anchoring, relay: { expiresAfterMs: 1000 } });
  handles.add(gateway); assert.equal(gateway.mode, 'per-call');
  ledger.fixture = { mode: gateway.mode, syntheticAnchoring: true, expiryMs: 1000, initialClock: clock };

  ledger.phase = 'healthy-connected-positive'; const positiveStart = h2Trace.length;
  setH2AwaitHook(name => { if (name === WAIT) { positiveWaits++; f.persist(); } return previous?.(name); });
  const healthy = await gateway.run(tool.name, relayTitle); setH2AwaitHook(previous);
  ledger.healthy = healthy; ledger.healthyTrace = h2Trace.slice(positiveStart);
  assert.equal(healthy.status, 'FORWARDED', JSON.stringify(healthy)); assert.equal(healthy.recorded, true);
  assert.match(healthy.operationId, /^mcp-call:[0-9a-f]{64}$/); assert.equal(positiveWaits, 1);
  assert.equal(calls(), 1); assert.equal(existsSync(f.paths(healthy.operationId).attempt), true);
  assert.deepEqual(relayEvents(f, healthy.operationId).map(event => event.type), ['RELAY_INTENT_RECORDED', 'RELAY_RESULT_RECORDED']);
  snapshot('healthy', healthy.operationId);

  ledger.phase = 'request-only-loss'; const existing = new Set(f.state().relays.keys()), faultStart = h2Trace.length;
  const storage = f.config.storage, marker = join(storage, 'irontrellis-storage-generation.json');
  const anchors = readdirSync(dirname(f.local.historyFile)).filter(name => name.startsWith(basename(f.local.historyFile) + '.attempt-storage-'));
  assert.equal(anchors.length, 1); const anchor = join(dirname(f.local.historyFile), anchors[0]);
  const markerBefore = readFileSync(marker), anchorBefore = readFileSync(anchor);
  save('generation-marker-before.json', markerBefore); save('generation-anchor-before.json', anchorBefore);
  setH2AwaitHook(name => {
    if (name === WAIT) {
      faultWaits++; assert.equal(faultWaits, 1);
      const state = f.state(), candidates = [...state.relays.values()].filter(chain => !existing.has(chain.intentId));
      assert.equal(candidates.length, 1); const chain = candidates[0], id = chain.intentId;
      assert.match(id, /^mcp-call:[0-9a-f]{64}$/); assert.equal(chain.status, 'PENDING');
      assert.ok(state.intentAdmissions.has(id)); assert.equal(state.intentConsumptions.has(id), false);
      assert.equal(existsSync(f.paths(id).attempt), false); assert.equal(calls(), 1);
      ledger.operationId = id; ledger.registration = { event: relayEvents(f, id)[0], chain, signs };
      assert.equal(relayEvents(f, id).length, 1); assert.equal(ledger.registration.event.type, 'RELAY_INTENT_RECORDED');
      snapshot('registered-before-loss', id);
      removed = f.requestPath(id); removedBytes = readFileSync(removed); save('removed-request.json', removedBytes);
      ledger.generationBefore = checkStorageGeneration(f.local.historyFile, storage, f.binding(), f.storageView());
      clock = chain.expiresAt + 1; ledger.clockAfterLoss = clock;
      loseRequest = () => {
        lossInjections++; assert.equal(lossInjections, 1);
        rmSync(removed); assert.equal(existsSync(removed), false);
        ledger.generationAfterLoss = checkStorageGeneration(f.local.historyFile, storage, f.binding(), f.storageView());
        assert.equal(ledger.generationAfterLoss.generationId, ledger.generationBefore.generationId);
        assert.equal(ledger.generationAfterLoss.storageId, ledger.generationBefore.storageId);
        snapshot('request-lost-before-expiry', id);
      };
      if (lossPhase === 'before-expiry') loseRequest();
    }
    // The preparatory reader now refuses already absent requests before signing.
    // This second case crosses that check and loses only the file during the real SIGN await.
    if (lossPhase === 'during-sign' && name === 'execution/guardedSigner/signHash:1' && loseRequest !== undefined && lossInjections === 0) loseRequest();
    return previous?.(name);
  });
  const actual = await gateway.run(tool.name, { title: 'Synthetic request-only expiry' });
  setH2AwaitHook(previous); ledger.actual = actual; ledger.faultTrace = h2Trace.slice(faultStart);
  ledger.phase = 'actual-returned'; assert.equal(faultWaits, 1); assert.equal(actual.operationId, ledger.operationId);
  assert.equal(lossInjections, 1, 'native request loss reached the selected phase');
  assert.equal(actual.reason, lossPhase === 'before-expiry' ? 'RELAY_STORAGE_MISMATCH' : 'STORAGE_UNAVAILABLE', JSON.stringify(actual));
  assert.equal(actual.recorded, true); assert.equal(calls(), 1);
  const after = snapshot('actual-returned', ledger.operationId), before = ledger.snapshots.find(item => item.label === 'request-lost-before-expiry');
  assert.equal(after.requestPresent, false); assert.equal(after.attemptPresent, false);
  assert.equal(after.historySha256, before.historySha256, 'failed own expiry adds no signed history row');
  assert.equal(after.relay.status, 'PENDING'); assert.equal(after.consumption, null);
  assert.equal(signs - ledger.registration.signs, lossPhase === 'before-expiry' ? 0 : 1,
    'preparatory refusal signs nothing; loss during SIGN reaches the connector exactly once');
  const expiryAwaitObserved = ledger.faultTrace.some(mark => mark.kind === 'AWAIT' && mark.name === EXPIRE);
  assert.equal(expiryAwaitObserved, lossPhase === 'during-sign', 'only the post-preparation case enters the expiry write await');
  assert.equal(ledger.faultTrace.some(mark => mark.kind === 'DISPATCH_START'), false);
  assert.equal(ledger.faultTrace.some(mark => mark.kind === 'VALIDATE' && mark.name === 'V1'), false);
  assert.deepEqual(readFileSync(marker), markerBefore); assert.deepEqual(readFileSync(anchor), anchorBefore);
  save('generation-marker-after.json', readFileSync(marker)); save('generation-anchor-after.json', readFileSync(anchor));
  ledger.comparison = { actualStatus: actual.status, actualReason: actual.reason,
    expectedByLiteralR4Section6_4Row395: 'unknown dispatch state', literalUnknownAnswerObserved: actual.status === 'OUTCOME_UNKNOWN',
    historyChangedAfterLoss: after.historySha256 !== before.historySha256, providerCallDeltaAfterLoss: after.providerCalls - before.providerCalls,
    expirySignerDelta: signs - ledger.registration.signs, expiryAwaitObserved, lossPhase,
    privateCoreHostRefusalAndBaseResult: 'Source-correlated from exact control/data/return, not directly observed or instrumented.' };
  json('observation.json', ledger);
  assert.equal(actual.status, 'OUTCOME_UNKNOWN', 'accepted E07 requires unknown dispatch after this real request-only expiry refusal');
  assert.equal(actual.externalOutcome, 'NOT_PROVEN');
  assert.equal(Object.hasOwn(actual, 'message'), false, 'E07 does not select a call refusal message');
  t.diagnostic(JSON.stringify({ healthy: { status: healthy.status, operationId: healthy.operationId, providerCalls: 1 },
    actual, comparison: ledger.comparison, qualification: 'Accepted E07 native regression only; private host/no-start values remain source-correlated.' }));
});
