// Response deadlines must not release ownership of background refusal writes.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { tracked } from './support/tmp.mjs';
import * as core from '../src/index.ts';
import { openGatewaySharedCore } from '../src/store.ts';
import { generateKeyPair, signHashWith } from '../src/crypto/suites.ts';

for (const failSigner of [false, true]) test(`close drains budgeted spool and own refusal writes, signer ${failSigner ? 'fails' : 'succeeds'}`, { timeout: 30_000 }, async t => {
  const directory = tracked(mkdtempSync(join(tmpdir(), 'h2-shared-pending-close-')));
  const config = { historyFile: join(directory, 'history.jsonl'), domain: core.createLocalDomain(), owner: 'operations', controller: 'operator', now: () => 100, witness: false };
  const owner = await core.createLocalAttemptOwner(config); t.after(() => owner.close());
  await owner.createAgent({ id: 'bea' }); await owner.createRole({ id: 'reviewer' });
  await owner.appoint({ agent: 'bea', role: 'reviewer', tenure: 'shift:1', number: 1 });
  const pair = generateKeyPair('ed25519', 'shared-pending-close-key');
  await owner.admitRuntime({ session: 'session:1', agent: 'bea', epoch: 1, key: 'key:1', credential: pair.credential, expiresAt: 10000 });
  let release, signing = 0, closed = false;
  const held = new Promise(resolve => { release = resolve; }); t.after(() => release());
  const sign = signHashWith(pair);
  const shared = await openGatewaySharedCore({ ...config, session: 'session:1', refusalPolicy: { coalesceMs: 0, maxPerMinute: 6, recordBudgetMs: 100 }, async signHash(hash) {
    signing++; await held;
    if (failSigner) throw new Error('controlled signer failure');
    return sign(hash);
  } });
  t.after(() => shared.close());
  writeFileSync(config.historyFile + '.refusals.spool', JSON.stringify({ version: 'irontrellis-refusal-spool/1', refusalId: 'refusal:' + 'f'.repeat(64), attemptedAt: 100,
    request: { actorId: 'bea', action: 'queued-write', resource: 'incident:42' } }) + '\n');
  const simulator = core.createSimulatedAdapter();
  const adapter = { adapterProfile: simulator.adapterProfile, submit(value) { return simulator.submit(value); }, reconcile(value) { return simulator.reconcile(value); } };
  const result = await shared.run({ id: 'denied', intentId: 'intent:denied', action: 'read', resource: 'incident:42', role: 'reviewer', tenure: 'shift:1', termsCommitment: core.commitTerms({ fixture: 'pending-close' }) }, adapter,
    { stageFirstAdmission: true, noDispatchStart: () => true, async beforeInvoke() { return { status: 'READY' }; } });
  assert.equal(result.status, 'NOT_AUTHORIZED'); assert.equal(result.refusalNotRecorded.reason, 'SPOOLED');
  assert.equal(signing, 2, 'both the queued and current refusal are still signing');
  const closing = shared.close(); assert.strictEqual(shared.close(), closing);
  closing.then(() => { closed = true; });
  await new Promise(resolve => setImmediate(resolve));
  const premature = closed;
  release(); await closing;
  assert.equal(premature, false, 'close must retain both writes beyond the response deadline');
  assert.equal(closed, true);
  const refusals = owner.exportHistory().filter(e => e.type === 'REQUEST_REFUSED').length;
  assert.equal(refusals, failSigner ? 0 : 1, 'same-head competing writes append at most one refusal');
});
