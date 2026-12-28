import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, realpathSync, chmodSync, readdirSync, rmSync, fstatSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { WorkFile, RecordStoreError } from '../dist/mem-internal/work-file.js';
import { EngineError } from '../dist/errors.js';
import { throwWithCleanup, primaryCleanupFailure } from '../dist/mem-internal/cleanup-error.js';

test('restored WorkFile unlinks before writes, handles partial writes and closes once', () => {
  const parent = mkdtempSync(join(realpathSync(tmpdir()), 'r3-work-file-')); chmodSync(parent, 0o700);
  let fd; let written = 0; let reads = 0;
  const file = new WorkFile({ tempParent: parent, onWritten: n => written += n, onRead: () => reads++,
    fault: operation => operation === 'write' ? { maximumBytes: 2 } : undefined,
    wrote: descriptor => { fd = descriptor; assert.deepEqual(readdirSync(parent), []); } });
  try {
    assert.equal(file.append(Buffer.from('abcdef')), 0);
    assert.equal(file.append(Buffer.from('gh')), 6);
    assert.equal(written, 8);
    assert.equal(file.read(1, 6).toString(), 'bcdefg'); assert.equal(reads, 1);
    file.close(); file.close();
    assert.throws(() => fstatSync(fd), { code: 'EBADF' });
    assert.throws(() => file.read(0, 1), e => e instanceof EngineError && e instanceof RecordStoreError && e.detail.reason === 'FACTS_CLOSED');
  } finally { file.close(); rmSync(parent, { recursive: true, force: true }); }
});

test('restored WorkFile retains create cause and refuses reuse after failure', () => {
  const original = Object.assign(new Error('disk full'), { code: 'ENOSPC' });
  const file = new WorkFile({ fault: operation => { if (operation === 'create') throw original; } });
  assert.throws(() => file.append(Buffer.from('a')), e => e instanceof EngineError && e.cause === original && e.detail.reason === 'WORK_SPACE_UNAVAILABLE' && e.detail.token === 'ENOSPC');
  assert.throws(() => file.append(Buffer.from('b')), e => e.detail.reason === 'FACTS_CLOSED');
  file.close();
});

test('cleanup arbitration preserves primary identity and never invokes unsafe cleanup accessor', () => {
  const first = new Error('primary'); const second = new Error('cleanup');
  assert.throws(() => throwWithCleanup(first, [second], 'context'), e => e === first);
  assert.deepEqual(first.cleanupErrors, [second]); assert.ok(Object.isFrozen(first.cleanupErrors));
  let getterCalls = 0;
  const unsafe = new Error('unsafe'); Object.defineProperty(unsafe, 'cleanupErrors', { get() { getterCalls++; throw new Error('getter'); } });
  assert.throws(() => throwWithCleanup(unsafe, [second], 'context'), e => e instanceof AggregateError && e.cause === unsafe && primaryCleanupFailure(e) === unsafe && e.errors[1] === second);
  assert.equal(getterCalls, 0);
});
