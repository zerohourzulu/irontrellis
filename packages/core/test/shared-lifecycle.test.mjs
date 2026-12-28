import "../../../scripts/test-runner-only.mjs"; import assert from 'node:assert/strict';
import { test } from 'node:test';
import { sharedLifecycle } from '../src/shared-lifecycle.ts';

const deferred = () => {
  let resolve;
  const promise = new Promise((done) => { resolve = done; });
  return { promise, resolve };
};

test('close drains admitted work once and refuses new operations immediately', async () => {
  const first = deferred(), second = deferred();
  let closes = 0;
  const life = sharedLifecycle(() => { closes++; }, () => new Error('closed'));
  const a = life.run(async () => { await first.promise; return 1; });
  const b = life.run(async () => { await second.promise; return 2; });
  const closing = life.close();
  assert.strictEqual(life.close(), closing);
  assert.throws(() => life.runSync(() => 3), /closed/);
  await assert.rejects(life.run(() => 4), /closed/);
  first.resolve();
  assert.equal(await a, 1);
  assert.equal(closes, 0);
  second.resolve();
  assert.equal(await b, 2);
  await closing;
  assert.equal(closes, 1);
});

test('failures and synchronous reentrant close release exactly once', async () => {
  let closes = 0, closing;
  const life = sharedLifecycle(() => { closes++; }, () => new Error('closed'));
  assert.throws(() => life.runSync(() => { closing = life.close(); throw new Error('work'); }), /work/);
  await closing;
  assert.equal(closes, 1);
  const other = sharedLifecycle(() => { closes++; }, () => new Error('closed'));
  await assert.rejects(other.run(() => { throw new Error('async work'); }), /async work/);
  await other.close();
  assert.equal(closes, 2);
});

test('resource close failures are retained and never retried', async () => {
  let closes = 0;
  const life = sharedLifecycle(() => { closes++; throw new Error('dispose'); }, () => new Error('closed'));
  const closing = life.close();
  await assert.rejects(closing, /dispose/);
  assert.strictEqual(life.close(), closing);
  assert.equal(closes, 1);
});

test('close waits for asynchronous teardown and retains its failure', async () => {
  const teardown = deferred();
  let closes = 0, completed = false;
  const life = sharedLifecycle(async () => { closes++; await teardown.promise; throw new Error('late dispose'); }, () => new Error('closed'));
  const closing = life.close();
  closing.finally(() => { completed = true; }).catch(() => {});
  await Promise.resolve();
  assert.equal(closes, 1);
  assert.equal(completed, false);
  await assert.rejects(life.run(() => 1), /closed/);
  teardown.resolve();
  await assert.rejects(closing, /late dispose/);
  assert.equal(completed, true);
  assert.strictEqual(life.close(), closing);
  assert.equal(closes, 1);
});
