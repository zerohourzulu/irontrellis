import "../../../scripts/test-runner-only.mjs"; import { test } from 'node:test';
import assert from 'node:assert/strict';
import { InspectNamePages, PAGE_SLOTS, TABLE_BYTES, FirstInspectDefect } from '../src/inspect-page.ts';

test('restored page preserves exact UTF-16 names, paging and expired leases', () => {
  const owner = new InspectNamePages(); const captured = []; const counts = []; let expired;
  const input = Array.from({length: PAGE_SLOTS + 1}, (_, i) => ({name: `name-${i}\ud800`, kind: i % 65536}));
  assert.equal(owner.tableBytes, TABLE_BYTES);
  assert.equal([...owner.privateMemoryBuffers()][0].byteLength, TABLE_BYTES);
  owner.consume(input, page => {
    counts.push(page.length); expired = page;
    for (let i = 0; i < page.length; i++) captured.push({name: page.nameAt(i), kind: page.kindAt(i)});
  });
  assert.deepEqual(counts, [PAGE_SLOTS, 1]); assert.deepEqual(captured, input);
  assert.throws(() => expired.nameAt(0), error => error.code === 'PAGE_BORROW_EXPIRED');
  owner.close(); assert.equal(owner.tableBytes, 0); assert.deepEqual([...owner.privateMemoryBuffers()], []);
  assert.throws(() => owner.consume([], () => undefined), error => error.code === 'PAGE_CLOSED');
});
test('page busy close and first-defect ordering retain exact original errors', () => {
  const owner = new InspectNamePages();
  owner.consume([{name: 'x', kind: 1}], () => {assert.throws(() => owner.close(), e => e.code === 'PAGE_BUSY');});
  owner.close();
  const first = new FirstInspectDefect(); const early = Error('early'), late = Error('late'), tie = Error('tie');
  first.consider(late, {pass: 3, area: 'root', name: 'x'});
  first.consider(early, {pass: 2, folder: 'a', check: 'privacy'});
  first.consider(tie, {pass: 2, folder: 'a', check: 'privacy'});
  assert.throws(() => first.throwIfAny(), e => e === early);
});
