// Incremental policy/audit-await coverage for the staged shared-owner path.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync, statSync, utimesSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { tracked } from './support/tmp.mjs';
import { h2Trace, setH2AwaitHook } from '#test-seams';
import * as core from '../src/index.ts';
import { openGatewaySharedCore } from '../src/store.ts';
import { generateKeyPair, signHashWith } from '../src/crypto/suites.ts';

const op = id => ({ id, intentId: 'intent:' + id, action: 'read', resource: 'incident:42', role: 'reviewer', tenure: 'shift:1', termsCommitment: core.commitTerms({ fixture: id }) });
const hooks = { stageFirstAdmission: true, noDispatchStart: () => true, async beforeInvoke() { return { status: 'READY' }; } };
const decision = (request, answer = 'ALLOW') => ({ identity: request.identity, requestHash: request.requestHash, decision: answer, diagnostics: [] });
async function fixture(t, policy) {
  const directory = tracked(mkdtempSync(join(tmpdir(), 'h2-shared-policy-')));
  const config = { historyFile: join(directory, 'history.jsonl'), domain: core.createLocalDomain(), owner: 'operations', controller: 'operator', now: () => 100, witness: false };
  const owner = await core.createLocalAttemptOwner(config); t.after(() => owner.close());
  await owner.createAgent({ id: 'bea' }); await owner.createRole({ id: 'reviewer' });
  await owner.appoint({ agent: 'bea', role: 'reviewer', tenure: 'shift:1', number: 1 });
  const pair = generateKeyPair('ed25519', 'shared-policy-key');
  await owner.admitRuntime({ session: 'session:1', agent: 'bea', epoch: 1, key: 'key:1', credential: pair.credential, expiresAt: 10000 });
  await owner.grant({ id: 'read', to: 'bea', actions: ['read'], resources: ['incident:42'], expiresAt: 9000 });
  const local = { ...config }; delete local.witness;
  const shared = await openGatewaySharedCore({ ...local, session: 'session:1', signHash: signHashWith(pair), additionalPolicy: policy });
  t.after(() => { setH2AwaitHook(undefined); return shared.close().catch(() => {}); });
  const simulator = core.createSimulatedAdapter(); let calls = 0;
  return { config, owner, shared, get calls() { return calls; }, adapter: { adapterProfile: simulator.adapterProfile,
    submit(value) { calls++; return simulator.submit(value); }, reconcile(value) { return simulator.reconcile(value); } } };
}

test('staged policy: evaluator and audit see no preparatory writes; one dispatch with V1/V2', async t => {
  let f, before; const phases = [];
  f = await fixture(t, { identity: 'policy:staged', async evaluate(request) {
    phases.push('evaluate'); assert.deepEqual(readFileSync(f.config.historyFile), before); await Promise.resolve(); return decision(request);
  }, async record(evidence) { phases.push('record'); assert.equal(evidence.result.decision, 'ALLOW'); assert.deepEqual(readFileSync(f.config.historyFile), before); await Promise.resolve(); } });
  before = readFileSync(f.config.historyFile); h2Trace.length = 0;
  const result = await f.shared.run(op('policy-control'), f.adapter, hooks);
  assert.equal(result.invocation.status, 'SUBMITTED', JSON.stringify(result)); assert.equal(f.calls, 1); assert.deepEqual(phases, ['evaluate', 'record']);
  assert.deepEqual(h2Trace.filter(e => e.kind === 'VALIDATE').map(e => e.name), ['V1', 'V2']);
  assert.deepEqual(h2Trace.filter(e => e.kind === 'AWAIT' && e.name.startsWith('policy/')).map(e => e.name),
    ['policy/evaluate', 'policy/bounded/race', 'policy/record', 'policy/bounded/race']);
});

for (const answer of ['DENY', 'throw', 'invalid', 'audit-failure']) test(`staged policy: ${answer} cannot publish preparatory records or dispatch`, async t => {
  const f = await fixture(t, { identity: 'policy:staged', async evaluate(request) {
    await Promise.resolve(); if (answer === 'throw') throw new Error('synthetic evaluator failure');
    if (answer === 'invalid') return { ...decision(request), identity: 'other-policy' };
    return decision(request, answer === 'DENY' ? 'DENY' : 'ALLOW');
  }, async record() { await Promise.resolve(); if (answer === 'audit-failure') throw new Error('synthetic audit failure'); } });
  const before = readFileSync(f.config.historyFile); let result, error;
  try { result = await f.shared.run(op('policy-' + answer), f.adapter, hooks); } catch (caught) { error = caught; }
  if (answer === 'audit-failure') assert.equal(error?.code, 'POLICY_EVIDENCE_UNAVAILABLE');
  else { assert.equal(result.status, 'POLICY_REFUSED', JSON.stringify(result)); assert.equal(result.reason, answer === 'DENY' ? 'DENY' : 'ERROR'); }
  assert.equal(f.calls, 0); assert.deepEqual(readFileSync(f.config.historyFile), before);
});

for (const point of [{ name: 'policy/evaluate', occurrence: 1 }, { name: 'policy/bounded/race', occurrence: 1 },
  { name: 'policy/record', occurrence: 1 }, { name: 'policy/bounded/race', occurrence: 2 }]) {
  for (const mutation of ['prefix', 'torn-tail', 'head', 'anchors', 'witness']) test(`staged policy: ${point.name}#${point.occurrence} ${mutation} refuses without append`, async t => {
    const f = await fixture(t, { identity: 'policy:staged', async evaluate(request) { await Promise.resolve(); return decision(request); }, async record() { await Promise.resolve(); } });
    let visits = 0, injected = false, bytesAfter;
    setH2AwaitHook(name => {
      if (name !== point.name || ++visits !== point.occurrence) return;
      injected = true; const path = f.config.historyFile;
      if (mutation === 'prefix') { const old = statSync(path), raw = readFileSync(path); raw[10] ^= 1; writeFileSync(path, raw); utimesSync(path, old.atime, old.mtime); }
      else if (mutation === 'torn-tail') writeFileSync(path, Buffer.concat([readFileSync(path), Buffer.from('{"unfinished":')]));
      else writeFileSync(mutation === 'anchors' ? core.anchorsPathFor(path) : path + (mutation === 'head' ? '.head' : '.witness.json'), '{malformed\n');
      bytesAfter = readFileSync(path);
    });
    let result, error; try { result = await f.shared.run(op('policy-tamper'), f.adapter, hooks); } catch (caught) { error = caught; }
    assert.equal(injected, true); assert.equal(f.calls, 0); assert.notEqual(result?.invocation?.status, 'SUBMITTED');
    assert.ok(error !== undefined || result?.status === 'NOT_ADMITTED', JSON.stringify(result));
    assert.deepEqual(readFileSync(f.config.historyFile), bytesAfter);
  });
}
