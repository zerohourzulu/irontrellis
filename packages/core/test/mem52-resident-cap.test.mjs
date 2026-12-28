import "../../../scripts/test-runner-only.mjs"; import assert from 'node:assert/strict';
import test from 'node:test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {ResidentArena, ResidentRows, RESIDENT_ARENA_BYTES} from '../src/resident-rows.ts';
import {pinPageChunks, unpinPageChunks} from '../src/slab-pool.ts';

test('MR-9 charges whole chunks, pinned old storage and every sibling against the same grant', () => {
  const arena = new ResidentArena(RESIDENT_ARENA_BYTES);
  const indexes = Array.from({length: 3}, () => new ResidentRows(arena, 'CHECKSUM'));
  const body = Buffer.alloc(3500, 19);
  const check = () => {
    const stores = new Set(indexes.flatMap(index => [...index.buffers()].map(view => view.buffer)));
    const total = [...stores].reduce((sum, store) => sum + store.byteLength, 0);
    assert.equal(total, arena.allocatedBytes);
    assert.ok(total <= arena.capacityLimit);
    return total;
  };
  // A full page per row. Grow two pools to pressure while the third competes for space.
  let refused = 0;
  for (let row = 0; row < 200; row++) {
    for (const index of indexes.slice(0, 2)) {
      if (!index.admit(row, body)) refused++;
      check();
    }
  }
  assert.ok(refused > 0);
  assert.equal(arena.capacityLimit, 1024 * 1024);
  const before = check();
  pinPageChunks();
  try {
    indexes[0].close();
    assert.equal(check(), before);
    assert.equal(indexes[2].admit(0, body), false);
    check();
    arena.grantCommittedEvents(4096);
    assert.ok(arena.capacityLimit <= 1024 * 1024 + 24 * 4096);
    assert.equal(indexes[2].admit(0, body), true);
    assert.ok(check() > before);
  } finally {
    unpinPageChunks();
  }
  assert.ok(check() < before);
  assert.deepEqual(indexes[2].read(0, Buffer.from), body);
  arena.grantCommittedEvents(0xffffffff);
  assert.equal(arena.capacityLimit, RESIDENT_ARENA_BYTES);
  for (const index of indexes) index.close();
  assert.equal(check(), 0);
});

test('distant physical row ids cost only the directory pages that resident rows use', () => {
  const arena = new ResidentArena(RESIDENT_ARENA_BYTES);
  const rows = new ResidentRows(arena, 'CHECKSUM');
  try {
    const body = Buffer.from('member');
    for (const id of [0, 42_000_000, 0xffffffff]) {
      assert.equal(rows.admit(id, body), true);
      assert.deepEqual(rows.read(id, Buffer.from), body);
    }
    assert.equal(rows.has(41_999_999), false);
    assert.equal(rows.census().directoryPages, 3);
    assert.ok(arena.allocatedBytes <= arena.capacityLimit);
  } finally {
    rows.close();
  }
});

test('frozen directories authenticate old rows and mutations within a small physical grant', t => {
  const parent = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'mr9-dir-'));
  const ledger = new OwnerMemoryLedger({stage3A: true});
  const limit = 128 * 1024;
  const arena = new ResidentArena(limit);
  const rows = new ResidentRows(arena, 'DIRECTORY_CHECKSUM', undefined, {tempParent: parent, ledger});
  t.after(() => { try { rows.close(); } finally { ledger.close(); fs.rmdirSync(parent); } });
  const value = i => Buffer.from('directory member ' + i);
  const capacity = () => {
    const shown = [...rows.buffers()].reduce((n, b) => n + b.buffer.byteLength, 0);
    assert.equal(shown, arena.allocatedBytes);
    assert.ok(shown <= limit);
  };
  for (let row = 0; row < 3800; row++) {
    assert.equal(rows.admit(row, value(row)), true, 'row '+row);
    capacity();
  }
  assert.ok(rows.census().frozenDirectoryPages >= 3);
  for (const row of [4, 500, 820, 1101, 3600]) {
    assert.deepEqual(rows.read(row, Buffer.from), value(row));
    assert.equal(rows.admit(row, value(row+1)), true);
    assert.deepEqual(rows.read(row, Buffer.from), value(row+1));
    assert.equal(rows.delete(row), true);
    assert.equal(rows.has(row), false);
    capacity();
  }
  const [, directory] = rows.workFiles();
  const read = directory.readInto;
  directory.readInto = function(offset, target, ...rest) {
    const result = read.call(this, offset, target, ...rest);
    target[10] ^= 1;
    return result;
  };
  assert.throws(() => rows.read(600, Buffer.from), /DIRECTORY_CHECKSUM/);
  delete directory.readInto;
  assert.deepEqual(rows.read(600, Buffer.from), value(600));
  pinPageChunks();
  try {
    const before = arena.allocatedBytes;
    rows.close();
    assert.equal(arena.allocatedBytes, before);
    capacity();
  } finally {
    unpinPageChunks();
  }
  assert.equal(arena.allocatedBytes, 0);
});

test('spill keeps recently read rows while releasing the same physical capacity as a cold run', t => {
  const parent = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'resident-recency-'));
  t.after(() => fs.rmdirSync(parent));
  const makeRows = () => {
    const ledger = new OwnerMemoryLedger({stage3A: true});
    const arena = new ResidentArena(32 * 4096);
    const rows = new ResidentRows(arena, 'CHECKSUM', undefined, {tempParent: parent, ledger});
    return {arena, rows, ledger};
  };
  const cold = makeRows(), hot = makeRows();
  const value = id => Buffer.alloc(4000, id);
  try {
    for (let id = 0; id < 96; id++) {
      // One early read must age out as fresh pages arrive.
      if (id === 1) assert.ok(cold.rows.read(0, b => b.equals(value(0))));
      if (id) assert.ok(hot.rows.read(0, b => b.equals(value(0))));
      for (const {rows, arena} of [cold, hot]) {
        assert.ok(rows.admit(id, value(id)));
        assert.ok(arena.allocatedBytes <= arena.capacityLimit);
      }
      assert.equal(hot.arena.allocatedBytes, cold.arena.allocatedBytes, 'backing stores at row '+id);
      assert.equal(hot.arena.pages, cold.arena.pages, 'leases at row '+id);
    }
    assert.ok(cold.rows.census().spillRuns > 1);
    assert.equal(cold.rows.isSpilled(0), true);
    assert.equal(hot.rows.isSpilled(0), false, 'the repeatedly read page stayed resident');
    assert.equal(hot.rows.isSpilled(1), true);
    assert.equal(hot.rows.census().spilledReads, 0);
    for (const id of [0, 1, 0, 1]) assert.ok(hot.rows.read(id, b => b.equals(value(id))));
    assert.equal(hot.rows.census().spilledReads, 2);
    for (let id = 0; id < 96; id++) assert.ok(hot.rows.read(id, b => b.equals(value(id))), 'row '+id);
  } finally {
    try { cold.rows.close(); } finally {
      try { hot.rows.close(); } finally { cold.ledger.close(); hot.ledger.close(); }
    }
  }
});
