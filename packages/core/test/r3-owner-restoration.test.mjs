import "../../../scripts/test-runner-only.mjs"; import assert from 'node:assert/strict';
import test from 'node:test';
import { createHash } from 'node:crypto';
import { appendFileSync, closeSync, fstatSync, mkdtempSync, openSync, rmSync, writeFileSync, writeSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { LoadedSessionOwner, LoadedLifetimeError } from '../src/mem-internal/loaded-session-owner.ts';
import { openPrivateLoaded } from '../src/mem-internal/session-loaded-adapter.ts';
import { tightOwnedLastLine, tailShape } from '../src/mem-internal/owned-tail-copy.ts';
import { EngineError } from '../src/errors.ts';

const FIELDS = ['dev', 'ino', 'size', 'mode', 'uid', 'gid', 'nlink', 'mtimeNs', 'ctimeNs'];
const errorFactory = (code, message, detail) => new EngineError(code, message, detail);
function fixture(t, overrides = {}) {
  const directory = mkdtempSync(join(tmpdir(), 'r3-owner-'));
  const path = join(directory, 'history.jsonl');
  const bytes = Buffer.from('{"n":0}\n');
  writeFileSync(path, bytes, { mode: 0o600 });
  const fd = openSync(path, 'r+');
  const stat = fstatSync(fd, { bigint: true });
  const identity = Object.freeze(Object.fromEntries(FIELDS.map(field => [field, stat[field]])));
  const runningHash = createHash('sha256').update(bytes);
  const source = Object.freeze({ format: 'irontrellis-event/2', size: bytes.length,
    sha256: runningHash.copy().digest('hex'), runningHash, identity, lastLine: bytes });
  const replaySource = Object.freeze({ format: source.format, bytes: bytes.length,
    events: 1, sha256: source.sha256, identity });
  const state = { events: [{}] };
  const calls = { mutation: 0, read: 0, prepared: 0, close: 0 };
  let closed = false;
  const preparedRead = projection => { calls.prepared++; return projection(state); };
  const session = {
    source: replaySource,
    withMutation(operation) { calls.mutation++; return operation(state, preparedRead); },
    mutationRows() { return state.events.length; },
    withRead(operation) { calls.read++; return operation(state); },
    materializeOrdinary() { return state; },
    get isClosed() { return closed; },
    close() { calls.close++; closed = true; },
    ...overrides,
  };
  let owner;
  t.after(() => {
    try { owner?.close(); } catch { /* Failure cases inspect their terminal cleanup below. */ }
    try { closeSync(fd); } catch (error) { if (error.code !== 'EBADF') throw error; }
    rmSync(directory, { recursive: true, force: true });
  });
  return { path, fd, bytes, source, replaySource, session, state, calls, preparedRead,
    owner() { owner ??= new LoadedSessionOwner(session, fd, source); return owner; } };
}
function reason(expected) {
  return error => error instanceof LoadedLifetimeError && error.reason === expected;
}

test('R3 owner retains tight detached metadata and idempotent resource closure', t => {
  const f = fixture(t), owner = f.owner();
  assert.equal(tightOwnedLastLine(undefined), undefined);
  assert.equal(tailShape(undefined), undefined);
  const direct = tightOwnedLastLine(f.bytes);
  assert.deepEqual(direct, f.bytes);
  assert.notEqual(direct.buffer, f.bytes.buffer);
  assert.deepEqual(tailShape(direct), { bytes: f.bytes.length, byteOffset: 0, backingBytes: f.bytes.length });
  const first = owner.withOriginalSource((fd, source) => {
    assert.equal(fd, f.fd);
    return source;
  });
  first.lastLine[0] = 0;
  first.runningHash.update('detached');
  const second = owner.withOriginalSource((_fd, source) => source);
  assert.deepEqual(second.lastLine, f.bytes);
  assert.equal(second.runningHash.copy().digest('hex'), f.source.sha256);
  assert.notEqual(second.lastLine.buffer, first.lastLine.buffer);
  owner.close(); owner.close();
  assert.equal(f.calls.close, 1);
  assert.throws(() => fstatSync(f.fd), { code: 'EBADF' });
  assert.equal(owner.diagnostics().sourceCloseAttempts, 1);
});

test('R3 owner preserves active-borrow and asynchronous-source-borrow refusals', t => {
  const f = fixture(t), owner = f.owner();
  owner.withRead(() => assert.throws(() => owner.close(), reason('ACTIVE_BORROW')));
  assert.throws(() => owner.withOriginalSource(() => Promise.resolve()), reason('ASYNC_BORROW'));
  assert.equal(owner.diagnostics().activeBorrows, 0);
  assert.equal(owner.diagnostics().terminal, false);
  assert.equal(owner.withRead(state => state.events.length), 1);
});

test('R3 append forwards preparedRead and publishes only the confirmed receipt', t => {
  const f = fixture(t), owner = f.owner(), tail = Buffer.from('{"n":1}\n');
  const value = owner.withAppend(f.path, (state, confirm, preparedRead) => {
    assert.equal(preparedRead, f.preparedRead);
    appendFileSync(f.path, tail);
    state.events.push({});
    assert.equal(preparedRead(current => current.events.length), 2);
    confirm(tail);
    return 'appended';
  });
  assert.equal(value, 'appended');
  const diagnostics = owner.diagnostics();
  assert.equal(diagnostics.receiptRevision, 1);
  assert.equal(diagnostics.logicalRows, 2);
  assert.equal(diagnostics.publishedRows, 2);
  assert.equal(diagnostics.currentOriginalSize, f.bytes.length + tail.length);
  assert.equal(f.calls.mutation, 1);
  assert.equal(f.calls.prepared, 1);
  assert.throws(() => owner.withAppend(f.path, () => undefined), reason('MISSING_RECEIPT'));
  assert.equal(owner.diagnostics().receiptRevision, 1);
});

test('R3 tail authenticates the prefix, forwards preparedRead, and preserves publication calls', t => {
  const f = fixture(t), owner = f.owner(), tail = Buffer.from('{"n":1}\n');
  appendFileSync(f.path, tail);
  let publishCalls = 0;
  const result = owner.withTail(f.path, controls => {
    const bytes = controls.read(f.bytes.length + tail.length);
    assert.deepEqual(bytes, tail);
    const observed = controls.observation(bytes);
    assert.equal(observed.prefixVerifiedBytes, f.bytes.length);
    return controls.apply(bytes, (state, preparedRead) => {
      assert.equal(preparedRead, f.preparedRead);
      state.events.push({});
      return preparedRead(current => current.events.length);
    });
  }, () => { publishCalls++; });
  assert.equal(result, 2);
  assert.equal(publishCalls, 2);
  assert.equal(owner.diagnostics().receiptRevision, 1);
  assert.equal(owner.diagnostics().publishedRows, 2);
  assert.deepEqual(owner.tailReadFailure(), { previousSize: f.bytes.length,
    requestedSize: f.bytes.length + tail.length, bytesRead: tail.length,
    readAttempts: 1, prefixVerifiedBytes: f.bytes.length });
});

test('R3 tail rejects an equal-byte foreign receipt and keeps the first refusal', t => {
  const f = fixture(t), owner = f.owner(), tail = Buffer.from('{"n":1}\n');
  appendFileSync(f.path, tail);
  let first;
  assert.throws(() => owner.withTail(f.path, controls => {
    const bytes = controls.read(f.bytes.length + tail.length);
    try { controls.observation(Buffer.from(bytes)); } catch (error) { first = error; }
    assert.ok(first instanceof LoadedLifetimeError);
    assert.equal(first.reason, 'INVALID_RECEIPT');
    assert.throws(() => controls.apply(bytes, () => undefined), error => error === first);
    return undefined;
  }, () => assert.fail('invalid receipt must not publish')), error => error === first);
  assert.equal(f.calls.mutation, 0);
  assert.equal(owner.diagnostics().receiptRevision, 0);
});

test('R3 tail rejects a changed old prefix before mutation', t => {
  const f = fixture(t), owner = f.owner(), tail = Buffer.from('{"n":1}\n');
  writeSync(f.fd, Buffer.from('!'), 0, 1, 0);
  appendFileSync(f.path, tail);
  assert.throws(() => owner.withTail(f.path, controls => controls.read(f.bytes.length + tail.length),
    () => assert.fail('changed prefix must not publish')), error =>
    error instanceof EngineError && error.code === 'HISTORY_CONFLICT' && error.detail.reason === 'TAIL_PREFIX_CHANGED');
  assert.equal(f.calls.mutation, 0);
  assert.equal(owner.diagnostics().receiptRevision, 0);
});

test('R3 adapter retains ordinary handoff identity and caller FD ownership on failure', t => {
  const f = fixture(t), handoff = Object.freeze({ kind: 'ORDINARY_HANDOFF', scan: {} });
  assert.equal(openPrivateLoaded(f.fd, () => handoff, errorFactory), handoff);
  assert.ok(fstatSync(f.fd).isFile());
  const cleanup = new Error('cleanup sentinel');
  const failing = { ...f.session, source: { ...f.replaySource, sha256: '0'.repeat(64) },
    close() { f.calls.close++; throw cleanup; } };
  assert.throws(() => openPrivateLoaded(f.fd, () => ({ kind: 'SESSION', replay: failing }), errorFactory), error =>
    error instanceof EngineError && error.code === 'HISTORY_CONFLICT' && error.cleanupError === cleanup);
  assert.equal(f.calls.close, 1);
  assert.ok(fstatSync(f.fd).isFile());
});

test('R3 promotion preserves throw-undefined and closes both resources once', t => {
  const cleanup = new Error('cleanup sentinel');
  const f = fixture(t, { materializeOrdinary() { throw undefined; }, close() { throw cleanup; } });
  const owner = f.owner();
  assert.throws(() => owner.materializeOrdinary(), error => error instanceof AggregateError &&
    error.message === 'LOADED_PRIMARY_AND_CLEANUP_FAILURE' && error.errors[0] === undefined && error.errors[1] === cleanup);
  assert.equal(owner.diagnostics().terminal, true);
  assert.equal(owner.diagnostics().sessionCloseAttempts, 1);
  assert.equal(owner.diagnostics().sourceCloseAttempts, 1);
  assert.throws(() => fstatSync(f.fd), { code: 'EBADF' });
  owner.close();
  assert.equal(owner.diagnostics().sessionCloseAttempts, 1);
});
