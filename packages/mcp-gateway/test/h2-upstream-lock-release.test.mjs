import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createDemoCase } from '../dist/demo.js';
import { createGateway } from '../dist/gateway.js';
import { h2Trace, setH2AwaitHook } from '../../core/test/support/seams-live.mjs';
import { tracked } from './support/tmp.mjs';

for (const boundary of ['upstream/await-004', 'upstream']) {
  test(`H2 ${boundary}: pending upstream releases V1 for a cooperating owner write`, { timeout: 20000 }, async t => {
    const root = tracked(mkdtempSync(join(tmpdir(), 'h2-upstream-lock-')));
    const f = await createDemoCase(join(root, 'case'), { mode: 'per-call', recordCalls: true });
    const gateway = await createGateway({ ...f.config, local: f.local });
    let release, reached, settled = false, intercepted = false;
    const held = new Promise(resolve => { release = resolve; });
    const entered = new Promise(resolve => { reached = resolve; });
    t.after(async () => {
      setH2AwaitHook(undefined); release();
      await gateway.close().catch(() => {}); f.owner.close();
      rmSync(root, { recursive: true, force: true });
    });
    h2Trace.length = 0;
    setH2AwaitHook(name => {
      if (name !== boundary || intercepted) return;
      intercepted = true; reached(); return held;
    });
    const pending = gateway.run('create_incident_ticket', { title: 'held upstream lock regression' });
    pending.then(() => { settled = true; }, () => { settled = true; });
    // The hook resolves entered synchronously. Its continuation runs only
    // after the V1 callback has returned its ordinary { pending } object.
    await Promise.race([entered, pending.then(result => assert.fail(`boundary not reached: ${JSON.stringify(result)}`))]);
    assert.equal(settled, false);
    const start = h2Trace.findIndex(entry => entry.kind === 'DISPATCH_START');
    const v1 = h2Trace.findIndex(entry => entry.kind === 'VALIDATE' && entry.name === 'V1');
    const unlock = h2Trace.findIndex((entry, index) => index > start && entry.kind === 'UNLOCK');
    assert.ok(v1 >= 0 && start > v1 && unlock > start);
    assert.ok(h2Trace.slice(v1, start).every(entry => !['AWAIT', 'UNLOCK'].includes(entry.kind)));
    assert.equal(h2Trace.some(entry => entry.kind === 'VALIDATE' && entry.name === 'V2'), false);
    const before = readFileSync(f.local.historyFile);
    // A real independently owned writer must acquire the same file lock and
    // append successfully while the gateway is still held at the await.
    await f.owner.createAgent({ id: 'cooperating-owner-during-upstream' });
    assert.equal(settled, false, 'owner work finishes before releasing the upstream gate');
    assert.notDeepEqual(readFileSync(f.local.historyFile), before);
    assert.equal(f.owner.exportHistory().filter(event => event.type === 'TRANSACTION_INTENT_CONSUMED').length, 0);
    h2Trace.push(Object.freeze({ kind: 'TEST_OWNER_WRITE_COMPLETE' }));
    release();
    const result = await pending;
    assert.equal(result.status, 'FORWARDED', JSON.stringify(result));
    assert.equal(readdirSync(f.directory).filter(name => /^ticket-\d+\.json$/.test(name)).length, 1);
    assert.equal(f.owner.exportHistory().filter(event => event.type === 'TRANSACTION_INTENT_CONSUMED').length, 1);
    assert.deepEqual(h2Trace.filter(entry => entry.kind === 'VALIDATE').map(entry => entry.name), ['V1', 'V2']);
    const writer = h2Trace.findIndex(entry => entry.kind === 'TEST_OWNER_WRITE_COMPLETE');
    const v2 = h2Trace.findIndex(entry => entry.kind === 'VALIDATE' && entry.name === 'V2');
    assert.ok(unlock < writer && writer < v2);
    console.log(JSON.stringify({ boundary, trace: h2Trace, status: result.status, tickets: 1, consumptions: 1 }));
  });
}
