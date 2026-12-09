import { test } from 'node:test';
import assert from 'node:assert/strict';
import { rmSync } from 'node:fs';
import * as core from '../src/index.ts';
import { RecordTree, RootLog } from '../src/state-roots.ts';
import { OrderedRecordKeys } from '../src/ordered-record-keys.ts';
import { createHash } from 'node:crypto';
import * as histories from './helpers/format2-histories.mjs';

test('interior record changes defer shifts; end edits remain incremental', () => {
  const leaf = i => new Uint8Array(32).fill(i);
  const log = new RootLog({ format: 'irontrellis-event/2', events: [], stateRecords: new Map(), sortedRecordKeys: [] });
  log.tree = new RecordTree([leaf(1), leaf(2)]);
  const original = log.tree;
  log.inserted(2, leaf(3));
  assert.equal(log.tree, original);
  log.removed(2);
  assert.equal(log.tree, original);
  log.inserted(0, leaf(4));
  assert.equal(log.tree, original);
  assert.equal(log.tree.leaves.length, 2);
  log.removed(0);
  assert.equal(log.tree.leaves.length, 2);
});

test('mixed deferred inserts, removals and updates match fresh roots', () => {
  const keys = new OrderedRecordKeys(), records = new Map(), events = [];
  const log = new RootLog({ format: 'irontrellis-event/2', events, stateRecords: records, sortedRecordKeys: keys });
  let seed = 7;
  const next = () => { seed = (seed * 1664525 + 1013904223) >>> 0; return seed; };
  for (let i = 0; i < 1000; i++) {
    const key = `intent\0${String(next() % 160).padStart(3, '0')}`;
    const at = keys.rank(key), prior = records.has(key), remove = next() % 4 === 0;
    if (remove && prior) { records.delete(key); keys.delete(key); log.removed(at); }
    else if (!remove) {
      const leaf = createHash('sha256').update(`${key}:${i}`).digest();
      records.set(key, { kind: 'intent', key, record: {}, leaf });
      if (prior) log.updated(at, leaf); else { keys.add(key); log.inserted(at, leaf); }
    }
    events.push({});
    if (i % 7 === 0 || i === 999) {
      const expected = core.rootOfLeaves([...keys].map(k => records.get(k).leaf));
      assert.equal(log.rootAt(i), expected, `after edit ${i}`);
    }
  }
});

test('signed history roots at every prefix match a fresh record-set root', async t => {
  const dir = histories.tempDir();
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const { events } = await histories.richHistory(dir);
  const replayed = core.replay(events.slice(0, 1));
  assert.equal(replayed.status, 'ACCEPTED');
  const state = replayed.state;
  const insert = RecordTree.prototype.insert;
  let interiorInserts = 0;
  RecordTree.prototype.insert = function (at, value) { if (at < this.leaves.length) interiorInserts++; return insert.call(this, at, value); };
  t.after(() => { RecordTree.prototype.insert = insert; });
  for (const event of events.slice(1)) {
    const applied = core.applyEvent(state, event);
    assert.equal(applied.ok, true, applied.reason);
    const all = core.stateRecordsOf(state).map(({kind, key, record}) => ({kind, key, record}));
    assert.equal(core.stateRootOf(state).root, core.stateRootOfRecords(all).root);
  }
  assert.equal(interiorInserts, 0);
  assert.equal(core.stateRootOf(state).root, core.replay(events).stateRoot);

  // Reconstruct earlier roots that were never read before the final replay.
  const untouched = core.replay(events.slice(0, 1));
  const end = core.replayFrom(untouched.state, events.slice(1));
  assert.equal(end.status, 'ACCEPTED');
  for (const position of [2, 7, 15, 30, events.length - 2]) {
    const expected = core.replay(events.slice(0, position + 1));
    assert.equal(expected.status, 'ACCEPTED');
    assert.equal(untouched.state.stateRoots[position], expected.stateRoot, `historical root ${position}`);
  }
});
