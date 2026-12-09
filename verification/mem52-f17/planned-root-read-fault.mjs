// f17 T1 (MR-123 (a)): preload before verification/mem52-f2-m29/anchors.mjs on a dense prefix. Bodies on disk (budget 0).
// After the planned root at position 7 returns, every append to the record store's work file is recorded; inside the
// planned root at position 8 every work-file read fails with EIO, and the first one must be of bytes appended since root 7
// (a row written since the previous root). Prints one FAULT line to stderr per faulted read.
import assert from 'node:assert/strict';
import {writeSync} from 'node:fs';
import path from 'node:path';
import {pathToFileURL} from 'node:url';

const fromRoot = name => import(pathToFileURL(path.resolve(name)).href);
const {LEDGER} = await fromRoot('packages/core/test/support/seams-live.mjs');
const {RecordStoreError} = await fromRoot('packages/core/src/s1/work-file.ts');
LEDGER.budgets = {bodyBudgetBytes: 0};
const written = []; let afterSeven = false, wrapped;
const merge = (start, length) => { const lastRange = written.at(-1); if (lastRange && lastRange[1] === start) lastRange[1] += length; else written.push([start, start + length]); };
LEDGER.commit = (_ledger, runtime, position) => {
  const store = runtime.store, files = [...store.workFiles()];
  if (position === 7) {
    assert.equal(runtime.rootMemo.hasPlan(7), true); assert.equal(files.length, 1);
    const [file] = files, append = file.append, verified = store.verifiedRoot;
    wrapped = file;
    file.append = function (bytes) { const start = Reflect.apply(append, this, [bytes]); if (afterSeven) merge(start, bytes.byteLength); return start; };
    store.verifiedRoot = function (...args) { try { return Reflect.apply(verified, this, args); } finally { afterSeven = true; store.verifiedRoot = verified; } };
  }
  if (position !== 8) return;
  assert.equal(runtime.rootMemo.hasPlan(8), true); assert.equal(files.length, 1); assert.equal(files[0], wrapped, 'the same work file as at root 7');
  const [file] = files, verified = store.verifiedRoot;
  store.verifiedRoot = function (...args) {
    const read = file.readInto; let first = true;
    file.readInto = (offset, _buffer, length) => {
      const since = written.some(([a, b]) => offset >= a && offset + length <= b);
      writeSync(2, 'FAULT ' + JSON.stringify({position, planned: true, fault: 'EIO', first, offset, length, writtenSinceRoot7: since, rangesSinceRoot7: written.length}) + '\n');
      first = false;
      throw new RecordStoreError('WORK_FILE_IO', 'EIO');
    };
    try { return Reflect.apply(verified, this, args); } finally { file.readInto = read; store.verifiedRoot = verified; }
  };
};
