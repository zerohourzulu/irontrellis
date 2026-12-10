// Response deadlines must not release ownership of background refusal writes.
import test from 'node:test';
import { noteRateLimited, rateCountPendingPathFor } from '../src/refusal-counts.ts';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { tracked } from './support/tmp.mjs';
import * as core from '../src/index.ts';
import { openGatewaySharedCore } from '../src/store.ts';
import { generateKeyPair, signHashWith } from '../src/crypto/suites.ts';

for (const failSigner of [false, true]) test(`close drains budgeted rate-count write, signer ${failSigner ? 'fails' : 'succeeds'}`, { timeout: 30_000 }, async t => {
  const directory = tracked(mkdtempSync(join(tmpdir(), 'h2-shared-pending-close-')));
  const config = { historyFile: join(directory, 'history.jsonl'), domain: core.createLocalDomain(), owner: 'operations', controller: 'operator', now: () => 100, witness: false };
  const owner = await core.createLocalAttemptOwner(config); t.after(() => owner.close());
  await owner.createAgent({ id: 'bea' }); await owner.createRole({ id: 'reviewer' });
  await owner.appoint({ agent: 'bea', role: 'reviewer', tenure: 'shift:1', number: 1 });
  const pair = generateKeyPair('ed25519', 'shared-pending-close-key');
  await owner.admitRuntime({ session: 'session:1', agent: 'bea', epoch: 1, key: 'key:1', credential: pair.credential, expiresAt: 10000 });
  let release, signing = 0, closed = false;
  const held = new Promise(resolve => { release = resolve; }); t.after(() => release()); const keep = setInterval(() => {}, 1000); t.after(() => clearInterval(keep)); // the deadline timer is unref'd: keep the loop alive (Node 22)
  const sign = signHashWith(pair);
  const shared = await openGatewaySharedCore({ ...config, session: 'session:1', refusalPolicy: { coalesceMs: 0, maxPerMinute: 6, recordBudgetMs: 100 }, async signHash(hash) {
    signing++; await held;
    if (failSigner) throw new Error('controlled signer failure');
    return sign(hash);
  } });
  t.after(() => shared.close());
  noteRateLimited(config.historyFile, 'bea', 100);
  const recorder = shared.recording().actor;
  const result = await recorder.flushRateCounts('bea', { deadlineMs: 100 });
  assert.equal(result.pendingReason, 'DEADLINE');
  assert.equal(signing, 1);
  const closing = shared.close(); assert.strictEqual(shared.close(), closing);
  closing.then(() => { closed = true; });
  await assert.rejects(recorder.flushRateCounts('bea'), error => error.code === 'READ_UNAVAILABLE');
  await new Promise(resolve => setImmediate(resolve));
  const premature = closed;
  release(); await closing;
  assert.equal(premature, false, 'close must retain the rate-count write and claim settlement beyond the response deadline');
  assert.equal(closed, true);
  assert.equal(readdirSync(directory).some(name => name.includes('.claimed.')), false, 'no stranded claim after close');
  assert.equal(owner.exportHistory().filter(e => e.type === 'REFUSALS_RATE_LIMITED').length, failSigner ? 0 : 1);
  const pending = readFileSync(rateCountPendingPathFor(config.historyFile), 'utf8').trim().split('\n').filter(Boolean).map(JSON.parse);
  assert.equal(pending.length, failSigner ? 1 : 0, 'failed write restores the durable batch; success consumes it');
  if (failSigner) { assert.equal(pending[0].actorId, 'bea'); assert.equal(pending[0].count, 1); }
});
