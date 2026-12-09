// E08/E13 scoped selector observation. Source14's fallback receipt is retained
// historically; accepted E13 now requires this Base-origin path to keep Base text.
// Uses only production public
// Gateway/owner APIs and the existing before-invoke scheduling seam.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { RELAY_CODES, relayCodeMessage } from '@ramex-labs/irontrellis/adapter';
import { h2Trace, setH2AwaitHook } from '../../core/test/support/seams-live.mjs';
import { relayStorageFixture } from './support/relay-storage-fixture.mjs';

const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

test('E08: valid u53 clock/head lag selects call.ACCESS_NOT_CURRENT; connected fresh call sends once', { timeout: 15_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'e08-call-selector' });
  const out = process.env.E08_EVIDENCE ?? join(f.directory, 'e08-evidence');
  mkdirSync(out, { recursive: true });
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: null, reason: 'E08 real per-call selector observation' });
  const clockReads = [], published = new Set(), snapshots = [], observation = { qualification: 'Synthetic offline anchoring report; native selector observation, not chain/VM acceptance.' };
  let last = Math.max(Date.now(), f.state().head.canonicalTime), floor = last, lag, injected = false, signs = 0, gateway;
  const now = () => {
    let value;
    if (lag !== undefined) { value = lag.old; floor = lag.catchup; lag = undefined; }
    else value = Math.max(Date.now(), floor, last);
    clockReads.push({ value, previous: last, stack: new Error('clock observation').stack });
    last = value;
    return value;
  };
  const snapshot = label => {
    const H = f.historyBytes(), state = f.state(), provider = join(f.directory, 'case', 'tickets.calls.jsonl');
    writeFileSync(join(out, `${label}-H.jsonl`), H);
    writeFileSync(join(out, `${label}-provider.jsonl`), existsSync(provider) ? readFileSync(provider) : Buffer.alloc(0));
    const value = { label, historySha256: sha(H), head: state.head, providerCalls: f.countCalls(),
      admissions: [...state.intentAdmissions.keys()], relays: [...state.relays.entries()],
      outcomes: [...state.intentOutcomeStates.entries()], consumptions: [...state.intentConsumptions.keys()],
      storageNames: readdirSync(f.config.storage).sort(), queue: gateway?.relayQueue() };
    snapshots.push(value); return value;
  };
  setH2AwaitHook(name => {
    if (name === 'before-invoke' && !injected) {
      injected = true;
      return (async () => {
        const before = f.state().head;
        const old = Math.max(last, before.canonicalTime);
        while (Date.now() <= old) await sleep(1);
        await f.owner.createAgent({ id: 'e08-peer-tick' });
        const after = f.state().head;
        assert.ok(after.canonicalTime > old, 'real peer row advances the head beyond one valid reader clock value');
        lag = { old, catchup: after.canonicalTime };
        observation.injection = { site: name, before, after, old, catchup: after.canonicalTime, privateStateMutation: false };
      })();
    }
    if (name === 'gateway/await-018') {
      const head = f.state().head.hash;
      if (!published.has(head)) {
        const report = f.persist(); published.add(head);
        writeFileSync(join(out, `synthetic-report-${report.reportDigest.slice(2)}.json`), report.canonicalText);
      }
    }
  });
  try {
    const tools = f.config.operations.map(({ name, upstream, tool, action, resource, approval }) => ({ name, upstream, tool, action, resource, approval }));
    gateway = await f.open({ mode: 'per-call', tools, recordCalls: true, role: 'analyst', tenure: 'shift:1',
      local: { ...f.local, now }, relay: { expiresAfterMs: 60_000 },
      connectorSigner: { session: f.connectorSigner.session, signHash(hash) { signs++; return f.connectorSigner.signHash(hash); } } });
    snapshot('before');
    const first = await gateway.run('create_incident_ticket', { title: 'E08 actual valid-clock selector' });
    observation.first = first; observation.signsAfterFirst = signs;
    snapshot('after-clock-lag');
    const positive = await gateway.run('create_incident_ticket', { title: 'E08 actual valid-clock selector' });
    observation.connectedPositive = positive; observation.signsAfterPositive = signs;
    snapshot('after-connected-positive');
    observation.tableHasExplicitKey = Object.hasOwn(RELAY_CODES.call, 'ACCESS_NOT_CURRENT');
    observation.selectedFallback = relayCodeMessage('call', 'ACCESS_NOT_CURRENT');
    observation.capabilities = { gatewayKeys: Object.keys(gateway), ownerApiOnly: true, newProductionSeams: false, registerHooks: false };
    console.log('E08_ACTUAL', JSON.stringify(observation));
    assert.equal(injected, true);
    assert.ok(clockReads.every((read, index) => Number.isSafeInteger(read.value) && read.value >= 0 && (index === 0 || read.value >= clockReads[index - 1].value)), 'every actual clock result is a nondecreasing u53');
    assert.equal(first.reason, 'ACCESS_NOT_CURRENT', JSON.stringify(first));
    assert.equal(first.status, 'NOT_DISPATCHED'); assert.equal(first.dispatchPerformed, false); assert.equal(first.externalOutcome, 'NOT_PROVEN');
    assert.match(first.operationId, /^mcp-call:[0-9a-f]{64}$/);
    assert.equal(Object.hasOwn(first, 'message'), false, 'a Base ACCESS refusal has no relay write message');
    assert.equal(Object.hasOwn(first, 'nextStep'), false, 'a Base ACCESS refusal has no relay write remedy');
    assert.deepEqual(observation.selectedFallback, {
      message: 'The history refused this write (ACCESS_NOT_CURRENT). Nothing was written.',
      nextStep: 'Run irontrellis verify, then relay-queue --operation <id>, and decide again from what they show.',
    }, 'the explicit key preserves the exact originally observed fallback bytes');
    assert.equal(snapshots[1].providerCalls, 0); assert.equal(observation.signsAfterFirst, 0);
    assert.equal(snapshots[1].relays.length, 0); assert.equal(existsSync(f.paths(first.operationId).attempt), false);
    assert.equal(positive.dispatchPerformed, true, JSON.stringify(positive)); assert.equal(positive.status, 'FORWARDED');
    assert.match(positive.operationId, /^mcp-call:[0-9a-f]{64}$/); assert.notEqual(positive.operationId, first.operationId, 'public per-call positive is a distinct operation, not a resume');
    assert.equal(f.countCalls(), 1); assert.equal(signs, 2);
    assert.deepEqual(f.state().events.filter(event => event.data.intentId === positive.operationId && event.type.startsWith('RELAY_')).map(event => event.data.kind ?? event.type), ['RELAY_INTENT_RECORDED', 'ANCHORED']);
    assert.equal(readdirSync(f.config.storage).some(name => name.includes('relay')), false);
    // Keep the strict E08 census oracle last so a missing key preserves the
    // connected positive and full raw evidence, as on the original Source12 red.
    assert.equal(observation.tableHasExplicitKey, true, 'E08: an actually relay-selected ACCESS_NOT_CURRENT requires an explicit call message key');
  } finally {
    observation.clockReads = clockReads; observation.snapshots = snapshots; observation.trace = h2Trace;
    writeFileSync(join(out, 'OBSERVATION-01.json'), JSON.stringify(observation, null, 2) + '\n');
    setH2AwaitHook(undefined); await gateway?.close();
  }
});
