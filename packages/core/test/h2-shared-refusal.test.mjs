// Refusal records are evidence, never permission to append after unvalidated tamper.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync, statSync, utimesSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { tracked } from './support/tmp.mjs';
import * as core from '../src/index.ts';
import { openGatewaySharedCore } from '../src/store.ts';
import { generateKeyPair, signHashWith } from '../src/crypto/suites.ts';

for (const budgeted of [false, true]) for (const mutation of ['none', 'prefix', 'torn-tail', 'head', 'anchors', 'witness']) test(`shared refusal signing: ${budgeted ? 'budgeted' : 'ordinary'} ${mutation} preserves validation before append`, async t => {
  const directory = tracked(mkdtempSync(join(tmpdir(), 'h2-shared-refusal-')));
  const config = { historyFile: join(directory, 'history.jsonl'), domain: core.createLocalDomain(), owner: 'operations', controller: 'operator', now: () => 100, witness: false };
  const owner = await core.createLocalAttemptOwner(config); t.after(() => owner.close());
  await owner.createAgent({ id: 'bea' }); await owner.createRole({ id: 'reviewer' });
  await owner.appoint({ agent: 'bea', role: 'reviewer', tenure: 'shift:1', number: 1 });
  const pair = generateKeyPair('ed25519', 'shared-refusal-key');
  await owner.admitRuntime({ session: 'session:1', agent: 'bea', epoch: 1, key: 'key:1', credential: pair.credential, expiresAt: 10000 });
  // No grant: Core denies and signs REQUEST_REFUSED, rather than staging an intent.
  const second = Math.floor(statSync(config.historyFile).mtimeMs / 1000); utimesSync(config.historyFile, second, second);
  const sign = signHashWith(pair), local = { ...config }; delete local.witness;
  let injected = false, after, calls = 0, release, entered;
  const held = new Promise(resolve => { release = resolve; }), signing = new Promise(resolve => { entered = resolve; });
  t.after(() => release());
  const shared = await openGatewaySharedCore({ ...local, session: 'session:1',
    ...(budgeted ? { refusalPolicy: { coalesceMs: 0, maxPerMinute: 6, recordBudgetMs: 1 } } : {}), async signHash(hash) {
    if (budgeted) { entered(); await held; }
    if (!injected && mutation !== 'none') {
      injected = true; const path = config.historyFile;
      if (mutation === 'prefix') {
        const before = statSync(path, { bigint: true }), raw = readFileSync(path), at = raw.indexOf(Buffer.from('"bea"'));
        assert.ok(at >= 0 && at < raw.lastIndexOf(10, raw.length - 2)); raw[at + 1] ^= 1;
        writeFileSync(path, raw); utimesSync(path, second, second);
        const post = statSync(path, { bigint: true }); assert.equal(post.size, before.size); assert.equal(post.mtimeNs, before.mtimeNs);
      } else if (mutation === 'torn-tail') writeFileSync(path, Buffer.concat([readFileSync(path), Buffer.from('{"unfinished":')]));
      else writeFileSync(mutation === 'anchors' ? core.anchorsPathFor(path) : path + (mutation === 'head' ? '.head' : '.witness.json'), '{malformed\n');
      after = readFileSync(path);
    }
    return sign(hash);
  } });
  t.after(() => shared.close().catch(() => {}));
  const simulator = core.createSimulatedAdapter();
  const running = shared.run({ id: 'denied', intentId: 'intent:denied', action: 'read', resource: 'incident:42', role: 'reviewer', tenure: 'shift:1', termsCommitment: core.commitTerms({ fixture: 'refusal' }) },
    { adapterProfile: simulator.adapterProfile, submit(value) { calls++; return simulator.submit(value); }, reconcile(value) { return simulator.reconcile(value); } },
    { stageFirstAdmission: true, noDispatchStart: () => true, async beforeInvoke() { return { status: 'READY' }; } });
  let result;
  if (budgeted) {
    await signing; result = await running;
    assert.equal(result.refusalRecorded, false); assert.equal(result.refusalNotRecorded.reason, 'SPOOLED');
    {
      let closed = false;
      const closing = shared.close().then(() => { closed = true; });
      await assert.rejects(shared.run({ id: 'after-close' }, simulator, {}), error => error.code === 'READ_UNAVAILABLE');
      await new Promise(resolve => setImmediate(resolve));
      const closedBeforeSigner = closed;
      release(); await closing;
      assert.equal(closedBeforeSigner, false, 'close must retain the refusal write after its response budget expires');
    }
    // The signer and synchronous conditional append finish through microtasks
    // before this next event-loop turn; no arbitrary delay or polling loop.
    await new Promise(resolve => setImmediate(resolve));
  } else result = await running;
  assert.equal(calls, 0); assert.equal(result.status, 'NOT_AUTHORIZED', JSON.stringify(result));
  if (mutation === 'none') { assert.equal(result.refusalRecorded, !budgeted); assert.equal(owner.exportHistory().at(-1).type, 'REQUEST_REFUSED'); }
  else { assert.equal(injected, true); assert.equal(result.refusalRecorded, false, JSON.stringify(result));
    assert.deepEqual(readFileSync(config.historyFile), after, 'no refusal history append after injected tamper'); }
});
