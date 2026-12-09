// Exercise the real planned-root path with an older spill extent at position 8.
// f17 copy of the round-2 probe (f17-02 d8be79be, verification/mem52-f2-m29/first-dependent-root.mjs), with the MR-123
// expectations: an incremental root at position 8 reads only the rows written since root 7 and their index neighbours, so
// the selected old extent (the last one root 7 read) is read at 8 only as such a neighbour (clean: position 8 returns
// either way; eio: refused WORK_FILE_IO / EIO at 8 when read there, else position 8 returns); a byte changed through a
// second write makes position 8 a full sweep (the fstat signal) that refuses WORK_FILE_MISMATCH; eio-persist keeps the
// fault on that extent after root 7, and the refusal comes at its next read (the final full sweep at the latest). Only
// the read strategy is used (reuse diagnosed a design not taken).
import assert from 'node:assert/strict';
import {fstatSync, openSync, closeSync, readSync, writeSync} from 'node:fs';
import {LEDGER} from '../../packages/core/test/support/seams-live.mjs';
import {OwnerMemoryLedger} from '../../packages/core/src/owner-memory-ledger.ts';
import {HELD_EVENT_SOURCE, replayHeldWithCombinedOwner} from '../../packages/core/src/replay-held-combined-owner.ts';

const [history, mode, strategy = 'read'] = process.argv.slice(2);
assert.ok(['clean', 'eio', 'changed', 'eio-persist'].includes(mode));
assert.equal(strategy, 'read');
const persisted = [];
let rootMetrics8;

function identity(fd) {
  const {dev, ino, size, ctimeNs, mtimeNs, mode, nlink} = fstatSync(fd, {bigint: true});
  return {dev, ino, size, ctimeNs, mtimeNs, mode, nlink};
}

let rootPosition, oldFile, target, previousRoot, currentRoot, lastBytes, beforeRoot;
let targetRead = false, reused = false;
let interveningWrites = 0, readsBeforeTarget = 0;
const oldExtents = [];
LEDGER.commit = (_ledger, runtime, position) => {
  if (position !== 7 && position !== 8) return;
  assert.equal(runtime.rootMemo.hasPlan(position), true);
  const store = runtime.store;
  const [file, ...others] = store.workFiles();
  assert.ok(file);
  assert.equal(others.length, 0);
  if (position === 7) oldFile = file;
  if (position === 8) {
    assert.match(previousRoot, /^0x[0-9a-f]{64}$/);
    assert.ok(oldExtents.length > 0);
    target = oldExtents.at(-1);
    assert.equal(oldFile, file, 'the old extent must still be in the same work file');
    assert.ok(target.offset + target.length <= file.length);
    if (mode === 'changed') {
      const envelope = Buffer.alloc(target.length);
      assert.equal(readSync(target.fd, envelope, 0, envelope.length, target.offset), envelope.length);
      const body = 4 + envelope.readUInt32LE(0);
      assert.ok(body < envelope.length);
      assert.equal(envelope[body], 0x7b, 'mutate a canonical JSON body byte, leaving its key intact');
      envelope[body] ^= 1;
      const before = identity(target.fd);
      assert.equal(writeSync(target.fd, envelope, body, 1, target.offset + body), 1);
      assert.equal(identity(target.fd).size, before.size);
    }
    beforeRoot = identity(target.fd);
  }
  const verifiedRoot = store.verifiedRoot;
  store.verifiedRoot = function () {
    rootPosition = position;
    const readInto = file.readInto;
    file.readInto = function (offset, buffer, length = buffer.byteLength) {
      if (strategy === 'reuse' && position === 8 && offset === target.offset && length === target.length) {
        // Diagnostic only: supply the previously authenticated bytes for this one extent.
        assert.equal(lastBytes.length, length);
        buffer.set(lastBytes);
        reused = true;
        return;
      }
      Reflect.apply(readInto, this, [offset, buffer, length]);
      if (position === 7) lastBytes = Buffer.from(buffer.subarray(0, length));
    };
    try {
      const root = Reflect.apply(verifiedRoot, this, []);
      if (position === 8) rootMetrics8 = this.rootMetrics();
      if (position === 7) previousRoot = root;
      else currentRoot = root;
      return root;
    } finally {
      if (position === 8) rootMetrics8 ??= this.rootMetrics();
      rootPosition = undefined;
      file.readInto = readInto;
      store.verifiedRoot = verifiedRoot;
    }
  };
};

function fault(operation, {fd, offset, length}) {
  if (mode === 'eio-persist' && operation === 'read' && target !== undefined && fd === target.fd && offset === target.offset && length === target.length) {
    persisted.push(rootPosition ?? 'outside a planned root');
    throw Object.assign(new Error('extent read failed'), {code: 'EIO'});
  }
  if (rootPosition === 7 && operation === 'read') {
    oldExtents.push({fd, offset, length});
    return;
  }
  if (operation === 'write' && previousRoot !== undefined && rootPosition === undefined && target === undefined) {
    const first = oldExtents[0];
    if (fd === first.fd) {
      assert.ok(oldExtents.every(extent => offset >= extent.offset + extent.length),
        'intervening writes are appends beyond all previously authenticated extents');
      interveningWrites++;
    }
  }
  if (rootPosition !== 8 || operation !== 'read') return;
  if (fd !== target.fd || offset !== target.offset || length !== target.length) {
    if (!targetRead) readsBeforeTarget++;
    return;
  }
  targetRead = true;
  if (mode === 'eio') {
    assert.deepEqual(identity(fd), beforeRoot);
    throw Object.assign(new Error('extent read failed'), {code: 'EIO'});
  }
}

const fd = openSync(history, 'r');
const ledger = new OwnerMemoryLedger({stage3A: true});
let error;
const diagnostic = failure => ({
  code: failure.code, detail: failure.detail, message: failure.message,
  ...(failure instanceof AggregateError ? {errors: failure.errors.map(diagnostic)} : {}),
});
try {
  const replay = replayHeldWithCombinedOwner(fd, {
    memoryLedger: ledger,
    plannedRoots: [7, 8],
    [HELD_EVENT_SOURCE]: true,
    storeOptions: {bodyBudgetBytes: 0, fault},
  });
  replay.recordView.close();
} catch (failure) {
  error = diagnostic(failure);
} finally {
  try { closeSync(fd); } finally { ledger.close(); }
}

if (mode === 'changed') assert.equal(targetRead, true, 'the swept (changed) file has the old extent read at position 8');
assert.equal(reused, false);
if (strategy === 'reuse') {
  assert.match(currentRoot, /^0x[0-9a-f]{64}$/, 'the reused extent allowed position 8 to return');
  if (mode === 'changed') {
    const containsMismatch = entry => entry?.code === 'READ_UNAVAILABLE' &&
      entry.detail?.reason === 'WORK_FILE_MISMATCH' || entry?.errors?.some(containsMismatch);
    assert.ok(containsMismatch(error), JSON.stringify(error));
  } else {
    assert.equal(error, undefined);
  }
} else if (mode === 'clean' || (mode === 'eio' && !targetRead)) {
  assert.equal(error, undefined);
  assert.match(currentRoot, /^0x[0-9a-f]{64}$/);
  assert.equal(rootMetrics8.fullSweeps, 0, 'position 8 was an incremental root');
} else if (mode === 'eio-persist') {
  assert.ok(persisted.length > 0, 'the extent was read again');
  if (persisted[0] === 8) assert.equal(currentRoot, undefined, 'read at 8 (a neighbour of a row written since root 7): refused there');
  else assert.match(currentRoot, /^0x[0-9a-f]{64}$/, 'position 8 returns: the extent was not read there');
  assert.deepEqual(error, {code: 'READ_UNAVAILABLE', detail: {reason: 'WORK_FILE_IO', token: 'EIO'}, message: 'WORK_FILE_IO'});
} else if (mode === 'eio') {
  assert.equal(currentRoot, undefined, 'read at 8: refused before the root returned');
  assert.deepEqual(error, {code: 'READ_UNAVAILABLE', detail: {reason: 'WORK_FILE_IO', token: 'EIO'}, message: 'WORK_FILE_IO'});
  assert.equal(rootMetrics8.fullSweeps, 0, 'refused by the incremental root');
} else {
  assert.equal(rootMetrics8.fullSweepsBySignal, 1, 'the fstat signal made position 8 a full sweep');
  assert.equal(currentRoot, undefined, 'position 8 must refuse before returning its root');
  const reason = mode === 'eio' ? 'WORK_FILE_IO' : 'WORK_FILE_MISMATCH';
  const detail = mode === 'eio' ? {reason, token: 'EIO'} : {reason};
  assert.deepEqual(error, {code: 'READ_UNAVAILABLE', detail, message: reason});
}
console.log(JSON.stringify({
  mode, strategy, authenticatedAt: 7, firstDependentRoot: 8, offset: target.offset,
  extentBytes: target.length, interveningWrites, readsBeforeTarget, targetRead, reused,
  previousRoot, currentRoot, error, persisted, rootMetrics8, targetReadAt8: targetRead,
}));