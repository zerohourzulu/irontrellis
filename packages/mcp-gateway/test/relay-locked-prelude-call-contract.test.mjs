// Finite E08 call selector: native stat EIO in actual own-EXPIRED locked
// prelude. Real per-call registration and unchanged retained-request facts.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs, { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { syncBuiltinESMExports } from 'node:module';
import { basename, dirname, join } from 'node:path';
import { RELAY_CODES, relayCodeMessage } from '@ramex-labs/irontrellis/adapter';
import { createGateway } from '../dist/gateway.js';
import { checkStorageGeneration } from '../dist/storage-generation.js';
import { readDispatchRequest } from '../dist/dispatch-files.js';
import { algorithmFor } from '../dist/data.js';
import { h2AwaitHook, h2Trace, setH2AwaitHook } from '../../core/test/support/seams-live.mjs';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';

const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const WAIT = 'gateway/await-018', EXPIRE = 'gateway/relay-await-002';
const chainEvents = (f, id) => f.state().events.filter(e => e.type.startsWith('RELAY_') && e.data.intentId === id);

test('E08 U4: actual own-EXPIRED stat EIO selects explicit call.READ_UNAVAILABLE with unchanged fallback text', { timeout: 20_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'e08-u4-own-expiry' });
  const out = process.env.E08_U4_CALL_EVIDENCE ?? join(f.directory, 'e08-u4-call-evidence');
  mkdirSync(out, { recursive: true });
  const observation = { scope: 'Native finite own-EXPIRED producer→call selector only; no all-code census or VM/wholeAT claim.',
    privateCoreErrorLimit: 'Only the direct public producer calibration catches authentic Core error/classifier. This call probe records the actual native stack and public outcome; its intermediate private Core error/host/Base predicates remain source-correlated.', snapshots: [] };
  const save = (name, bytes) => writeFileSync(join(out, name), bytes);
  const json = (name, value) => save(name, JSON.stringify(value, null, 2) + '\n');
  const previousHook = h2AwaitHook, originalStat = Object.getOwnPropertyDescriptor(fs, 'statSync'), originalStackLimit = Error.stackTraceLimit;
  let clock = Math.max(Date.now(), f.state().head.canonicalTime) + 1, signs = 0, gateway, arm = false, faulted = false, restored = false;
  const restoreNative = () => {
    arm = false;
    if (!restored) { Object.defineProperty(fs, 'statSync', originalStat); syncBuiltinESMExports(); Error.stackTraceLimit = originalStackLimit; restored = true; }
  };
  t.after(() => { setH2AwaitHook(previousHook); restoreNative(); });
  const snapshot = (label, id) => {
    const state = f.state(), H = f.historyBytes();
    save(`${label}.history.jsonl`, H);
    const provider = join(f.directory, 'case', 'tickets.calls.jsonl');
    save(`${label}.provider.jsonl`, existsSync(provider) ? readFileSync(provider) : Buffer.alloc(0));
    const s = { label, operationId: id, signs, providerCalls: f.countCalls(), historySHA256: digest(H), historyBytes: H.length,
      head: state.head, requestPresent: existsSync(f.requestPath(id)), attemptPresent: existsSync(f.paths(id).attempt),
      relay: state.relays.get(id), consumptionPresent: state.intentConsumptions.has(id), relayEvents: chainEvents(f, id) };
    observation.snapshots.push(s); return s;
  };
  try {
    await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: null, reason: 'e08-u4-own-expiry' });
    clock = Math.max(Date.now(), f.state().head.canonicalTime) + 1;
    f.local.now = () => clock;
    const { operations, ...baseConfig } = f.config;
    const ticket = operations.find(job => job.name === 'create_incident_ticket'); assert.ok(ticket);
    const tool = { name: ticket.name, upstream: ticket.upstream, tool: ticket.tool, resource: ticket.resource, approval: ticket.approval };
    gateway = await createGateway({ ...baseConfig, mode: 'per-call', tools: [tool], recordCalls: true, role: 'analyst', tenure: 'shift:1',
      local: f.local, connectorSigner: { session: f.connectorSigner.session, signHash(hash) { signs++; return f.connectorSigner.signHash(hash); } },
      anchoring: f.anchoring, relay: { expiresAfterMs: 1000 } });
    setH2AwaitHook(name => { if (name === WAIT) f.persist(); return previousHook?.(name); });
    const healthyStart = h2Trace.length;
    const healthy = await gateway.run(tool.name, relayTitle);
    observation.healthyConnected = healthy; observation.healthyTrace = h2Trace.slice(healthyStart);
    assert.equal(healthy.status, 'FORWARDED'); assert.equal(healthy.recorded, true); assert.equal(f.countCalls(), 1);
    assert.equal(existsSync(f.paths(healthy.operationId).attempt), true);
    snapshot('healthy-connected', healthy.operationId);
    setH2AwaitHook(previousHook);
    const known = new Set(f.state().relays.keys());
    const marker = join(f.config.storage, 'irontrellis-storage-generation.json');
    const anchorNames = readdirSync(dirname(f.local.historyFile)).filter(n => n.startsWith(basename(f.local.historyFile) + '.attempt-storage-'));
    assert.equal(anchorNames.length, 1); const anchor = join(dirname(f.local.historyFile), anchorNames[0]);
    const markerBefore = readFileSync(marker), anchorBefore = readFileSync(anchor);
    save('marker-before.json', markerBefore); save('anchor-before.json', anchorBefore);
    let waits = 0, expiryVisits = 0, registeredSigns, request, requestBefore, registered;
    fs.statSync = function (path, ...args) {
      if (arm && !faulted && String(path) === f.local.historyFile) {
        const stack = new Error('E08 U4 own-EXPIRED native stat fault').stack;
        if (stack.includes('#syncFile') && /at locked \(.*\/core\/dist\/session-writes\.js:/.test(stack)) {
          faulted = true;
          observation.fault = { method: 'statSync', code: 'EIO', path: String(path), signsSinceRegistration: signs - registeredSigns,
            stack, retiredBeforeThrow: true };
          // Subsequent Base no-start/generation/request reads use the exact
          // native function. This is a single pre-append stat failure only.
          restoreNative();
          throw Object.assign(new Error('synthetic own-EXPIRED locked-prelude stat EIO'), { code: 'EIO' });
        }
      }
      return originalStat.value.call(this, path, ...args);
    };
    Error.stackTraceLimit = 64; syncBuiltinESMExports();
    const faultStart = h2Trace.length;
    setH2AwaitHook(name => {
      if (name === WAIT) {
        waits++;
        const fresh = [...f.state().relays.values()].filter(r => !known.has(r.intentId));
        assert.equal(fresh.length, 1); const chain = fresh[0]; observation.operationId = chain.intentId;
        assert.equal(chain.status, 'PENDING'); assert.equal(existsSync(f.paths(chain.intentId).attempt), false);
        request = f.requestPath(chain.intentId); requestBefore = readFileSync(request);
        save('retained-request.json', requestBefore);
        observation.generationBefore = checkStorageGeneration(f.local.historyFile, f.config.storage, f.binding(), f.storageView());
        observation.request = readDispatchRequest(f.config.storage, chain.intentId,
          f.state().intentDeclarations.get(chain.intentId).data.termsCommitment, algorithmFor(f.local.domain));
        clock = chain.expiresAt + 1; observation.clockAfterRegistration = clock;
        registeredSigns = signs; registered = snapshot('registered-before-expiry', chain.intentId);
      }
      if (name === EXPIRE) { expiryVisits++; arm = true; }
      return previousHook?.(name);
    });
    const actual = await gateway.run(tool.name, { title: 'Synthetic E08 own-EXPIRED stat EIO' });
    setH2AwaitHook(previousHook); restoreNative();
    observation.actual = actual; observation.faultTrace = h2Trace.slice(faultStart); observation.waits = waits; observation.expiryVisits = expiryVisits;
    observation.generationAfter = checkStorageGeneration(f.local.historyFile, f.config.storage, f.binding(), f.storageView());
    const after = snapshot('after-own-expiry-refusal', observation.operationId);
    observation.selectedText = relayCodeMessage('call', 'READ_UNAVAILABLE');
    observation.callTableHasExplicitKey = Object.hasOwn(RELAY_CODES.call, 'READ_UNAVAILABLE');
    observation.nativeDescriptorRestored = fs.statSync === originalStat.value;
    assert.equal(waits, 1); assert.equal(expiryVisits, 1); assert.equal(faulted, true);
    assert.equal(actual.operationId, observation.operationId); assert.notEqual(actual.operationId, healthy.operationId);
    assert.equal(actual.status, 'NOT_DISPATCHED', JSON.stringify(actual)); assert.equal(actual.reason, 'READ_UNAVAILABLE');
    assert.equal(actual.externalOutcome, 'NOT_PROVEN'); assert.equal(actual.recorded, true);
    assert.equal(actual.message, observation.selectedText.message); assert.equal(actual.nextStep, observation.selectedText.nextStep);
    assert.deepEqual(observation.selectedText, { message: 'The history refused this write (READ_UNAVAILABLE). Nothing was written.',
      nextStep: 'Run irontrellis verify, then relay-queue --operation <id>, and decide again from what they show.' });
    assert.equal(signs - registeredSigns, 1); assert.equal(after.historySHA256, registered.historySHA256);
    assert.equal(after.providerCalls, registered.providerCalls); assert.equal(after.providerCalls, 1);
    assert.equal(after.attemptPresent, false); assert.equal(after.consumptionPresent, false); assert.equal(after.relay.status, 'PENDING');
    assert.deepEqual(after.relayEvents.map(e => e.data.kind ?? e.type), ['RELAY_INTENT_RECORDED']);
    assert.deepEqual(readFileSync(request), requestBefore); assert.deepEqual(readFileSync(marker), markerBefore); assert.deepEqual(readFileSync(anchor), anchorBefore);
    assert.deepEqual(observation.generationAfter, observation.generationBefore);
    save('marker-after.json', readFileSync(marker)); save('anchor-after.json', readFileSync(anchor));
    assert.equal(observation.faultTrace.some(e => e.kind === 'DISPATCH_START'), false);
    assert.equal(observation.faultTrace.some(e => e.kind === 'VALIDATE' && e.name === 'V1'), false);
    assert.equal(observation.nativeDescriptorRestored, true);
    // Last: preserve the entire observed caller/fault/positive receipt on the
    // old-source missing-key red; corrected source must own the selected key.
    assert.equal(observation.callTableHasExplicitKey, true, 'E08 actual call.READ_UNAVAILABLE selection requires an explicit key');
  } finally {
    setH2AwaitHook(previousHook); restoreNative();
    observation.nativeDescriptorRestored = fs.statSync === originalStat.value;
    json('OBSERVATION-01.json', observation); await gateway?.close();
  }
});
