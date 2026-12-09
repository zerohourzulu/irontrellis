// A-38 / KNOWN-ISSUES 70: allowed staged calls do not drain pending refusals.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { tracked } from './support/tmp.mjs';
import * as core from '../src/index.ts';
import { openGatewaySharedCore } from '../src/store.ts';
import { generateKeyPair, signHashWith } from '../src/crypto/suites.ts';
import { spooledRefusalCount } from '../src/refusal-spool.ts';
import { h2Trace, storeCounters } from '#test-seams';

for (const pending of [false, true]) test(`shared staged dispatch: ${pending ? 'pending' : 'empty'} refusal queue preserves exactly two scans and drains on denial`, async t => {
  const directory = tracked(mkdtempSync(join(tmpdir(), 'h2-shared-drain-')));
  const config = { historyFile: join(directory, 'history.jsonl'), domain: core.createLocalDomain(), owner: 'operations', controller: 'operator', now: () => 100, witness: false };
  const owner = await core.createLocalAttemptOwner(config); t.after(() => owner.close());
  await owner.createAgent({ id: 'bea' }); await owner.createRole({ id: 'reviewer' });
  await owner.appoint({ agent: 'bea', role: 'reviewer', tenure: 'shift:1', number: 1 });
  const pair = generateKeyPair('ed25519', 'shared-drain-key');
  await owner.admitRuntime({ session: 'session:1', agent: 'bea', epoch: 1, key: 'key:1', credential: pair.credential, expiresAt: 10000 });
  await owner.grant({ id: 'read', to: 'bea', actions: ['read'], resources: ['incident:42'], expiresAt: 9000 });
  const shared = await openGatewaySharedCore({ ...config, session: 'session:1', signHash: signHashWith(pair), refusalPolicy: { coalesceMs: 0, maxPerMinute: 6, recordBudgetMs: 1000 } });
  t.after(() => shared.close());
  const spool = config.historyFile + '.refusals.spool'; let spoolBytes;
  if (pending) {
    spoolBytes = Buffer.from(JSON.stringify({ version: 'irontrellis-refusal-spool/1', refusalId: 'refusal:' + 'f'.repeat(64), attemptedAt: 100,
      request: { actorId: 'bea', action: 'queued-write', resource: 'incident:42' } }) + '\n');
    writeFileSync(spool, spoolBytes);
  }
  const simulator = core.createSimulatedAdapter(); let calls = 0;
  const adapter = { adapterProfile: simulator.adapterProfile, submit(value) { calls++; return simulator.submit(value); }, reconcile(value) { return simulator.reconcile(value); } };
  const hooks = { stageFirstAdmission: true, noDispatchStart: () => true, async beforeInvoke() { return { status: 'READY' }; } };
  const op = (id, action) => ({ id, intentId: 'intent:' + id, action, resource: 'incident:42', role: 'reviewer', tenure: 'shift:1', termsCommitment: core.commitTerms({ fixture: id }) });
  const before = storeCounters.poolPrefixHashes; h2Trace.length = 0;
  const allowed = await shared.run(op('allowed', 'read'), adapter, hooks);
  const hashes = storeCounters.poolPrefixHashes - before;
  assert.equal(allowed.invocation.status, 'SUBMITTED', JSON.stringify(allowed)); assert.equal(calls, 1);
  assert.equal(hashes, 2); assert.deepEqual(h2Trace.filter(e => e.kind === 'VALIDATE').map(e => e.name), ['V1', 'V2']);
  assert.equal(owner.exportHistory().filter(e => e.type === 'REQUEST_REFUSED').length, 0);
  if (pending) assert.deepEqual(readFileSync(spool), spoolBytes, 'allowed dispatch leaves the pending audit input untouched');
  const denied = await shared.run(op('denied', 'write'), adapter, hooks);
  assert.equal(denied.status, 'NOT_AUTHORIZED'); assert.equal(denied.refusalRecorded, true, JSON.stringify(denied)); assert.equal(calls, 1);
  assert.equal(spooledRefusalCount(config.historyFile), 0);
  assert.equal(owner.exportHistory().filter(e => e.type === 'REQUEST_REFUSED').length, pending ? 2 : 1);
  console.log(JSON.stringify({ pending, allowedPrefixHashes: hashes, pendingDrainedOnDeniedCall: pending }));
});
