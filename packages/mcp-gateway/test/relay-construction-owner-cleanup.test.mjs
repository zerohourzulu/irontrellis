// Actual signed fixture/Core. Test-only child loader observes the real owner.
import "../../../scripts/test-runner-only.mjs"; import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import { registerHooks } from 'node:module';
import { existsSync, renameSync } from 'node:fs';

const key = Symbol.for('irontrellis.test.central-construction-owner');
let active;
const deferred = () => { let resolve; const promise = new Promise(yes => { resolve = yes; }); return { promise, resolve }; };
async function bounded(promise, label) {
  let timer;
  try { return await Promise.race([promise, new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(label)), 8000); })]); }
  finally { clearTimeout(timer); }
}
globalThis[key] = async (open, options) => {
  const observation = active;
  if (observation === undefined) return open(options);
  assert.equal(options.historyFile, observation.historyFile, 'fault only this owned fixture');
  const real = await open(options);
  observation.real = real;
  renameSync(observation.storage, observation.parked);
  observation.faultApplied = true;
  return Object.freeze({ ...real, async close() {
    observation.closeCalls++;
    await real.close();
    observation.drained = true;
    observation.entered.resolve();
    await observation.gate.promise;
    if (observation.cleanupError !== undefined) throw observation.cleanupError;
  } });
};
const token = 'openGatewaySharedCore({';
let instrumented = 0;
const loader = registerHooks({ load(url, context, next) {
  const result = next(url, context);
  if (!/\/packages\/mcp-gateway\/dist\/gateway\.js$/.test(url)) return result;
  const source = typeof result.source === 'string' ? result.source : Buffer.from(result.source).toString();
  assert.equal(source.split(token).length, 2, 'one actual shared constructor call');
  instrumented++;
  return { ...result, source: source.replace(token, 'globalThis[Symbol.for("irontrellis.test.central-construction-owner")](openGatewaySharedCore,{') };
} });
after(() => { loader.deregister(); delete globalThis[key]; });
const { createGateway } = await import('../dist/gateway.js');
const { GatewayError } = await import('../dist/data.js');
const { recordLookupHolds } = await import('../dist/record-lookup.js');
const { relayStorageFixture } = await import('./support/relay-storage-fixture.mjs');

for (const cleanupThrows of [false, true]) {
  test(`central construction owns real Core until awaited cleanup, cleanupThrows=${cleanupThrows}`, { timeout: 25000 }, async t => {
    const f = await relayStorageFixture(t, { label: `construction-owner-${cleanupThrows}` });
    const baseline = recordLookupHolds();
    const holder = await f.open();
    assert.notEqual(holder.status('create_incident_ticket').status, undefined);
    const withHolder = recordLookupHolds();
    assert.ok(withHolder > baseline, 'connected healthy gateway owns real registry references');
    const before = f.historyBytes();
    const observation = { historyFile: f.local.historyFile, storage: f.config.storage,
      parked: `${f.config.storage}.construction-parked`, real: undefined, closeCalls: 0,
      entered: deferred(), gate: deferred(), drained: false, faultApplied: false,
      cleanupError: cleanupThrows ? new Error('TEST_ONLY_POST_DRAIN_CLOSE_FAILURE') : undefined };
    active = observation;
    let settled = false;
    const opening = createGateway({ ...f.config, local: f.local, connectorSigner: f.connectorSigner, anchoring: f.anchoring });
    const rejected = opening.then(() => assert.fail('construction unexpectedly returned a Runtime'), error => { settled = true; return error; });
    try {
      await bounded(Promise.race([observation.entered.promise, rejected.then(() => assert.fail('construction settled before actual Core close/drain'))]), 'actual close was not entered');
      assert.equal(observation.faultApplied, true);
      assert.equal(observation.closeCalls, 1);
      assert.equal(observation.drained, true);
      await new Promise(resolve => setImmediate(resolve));
      assert.equal(settled, false, 'the construction error waits for the owned close promise');
      assert.throws(() => observation.real.historyHashAt(0), error => error.code === 'READ_UNAVAILABLE', 'actual owner is closed');
      // Reader creation failed before acquiring a hold. Assert observed counts,
      // not an invented extra hold for a lazy inspector.
      assert.equal(recordLookupHolds(), withHolder);
      renameSync(observation.parked, observation.storage);
      assert.notEqual(holder.status('create_incident_ticket').status, undefined, 'other real holder remains usable');
      observation.gate.resolve();
      const original = await bounded(rejected, 'construction error did not return');
      assert.ok(original instanceof GatewayError);
      assert.equal(original.code, 'STORAGE_UNAVAILABLE');
      // MR-185 (f22, the Coordinator's ruling 2026-11-29T16:35:36Z): the directory is the named field "path"; the detail names no path.
      assert.equal(original.detail, 'the directory does not exist', 'the actual retained-reader directory error survives');
      const { fieldsOf } = await import('../dist/data.js');
      assert.deepEqual(fieldsOf(original), { path: observation.storage }, 'the path survives as its own field');
      assert.notEqual(original, observation.cleanupError);
      assert.equal(recordLookupHolds(), withHolder);
      assert.equal(f.historyBytes().equals(before), true, 'failed construction appends no history');
      assert.equal(f.countCalls(), 0);
      active = undefined;
      await holder.close();
      assert.equal(recordLookupHolds(), baseline);
      const healthy = await f.open();
      assert.notEqual(healthy.status('create_incident_ticket').status, undefined);
      await healthy.close();
      assert.equal(recordLookupHolds(), baseline, 'healthy reopen/close restores the same registry baseline');
      assert.equal(instrumented, 1);
      t.diagnostic(JSON.stringify({ actualCore: true, faultAfterOpen: true, awaitedDrain: true, cleanupThrows,
        originalFailure: original.code, closeCalls: observation.closeCalls, registryReturnedToBaseline: true, Hunchanged: true, U: 0 }));
    } finally {
      active = undefined;
      observation.gate.resolve();
      if (existsSync(observation.parked) && !existsSync(observation.storage)) renameSync(observation.parked, observation.storage);
      if (observation.real !== undefined) await observation.real.close().catch(() => {});
      await Promise.allSettled([opening, rejected]);
      await holder.close();
    }
  });
}
