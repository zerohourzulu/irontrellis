import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, lstatSync, writeFileSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { EntityRuntime } from '../dist/entity-runtime.js';

// Exercise the real close method and real owned-parent filesystem cleanup.
// Component doubles inject a precise close failure without altering production seams.
function owner(t, failComponent) {
  const path = mkdtempSync(join(tmpdir(), 'entity-close96-'));
  t.after(() => rmSync(path, { recursive: true, force: true }));
  const st = lstatSync(path, { bigint: true }), value = Object.create(EntityRuntime.prototype);
  Object.assign(value, { closed: false, ownedWorkParent: { path, dev: st.dev, ino: st.ino },
    workParent: path, keepMemoryLedgerOpen: false, clearReadPins() {} });
  for (const key of ['foreignIndex','store','anchorList','packedItemGenerations','dutySources',
    'obligationSources','factFile','factRows','index','undoRecords','rootMemo','eventPayloads',
    'projectionHashBacking','frame','five','eventRecords','selector','ledger']) {
    value[key] = { close() { if (key === failComponent?.key) throw failComponent.error; } };
  }
  for (const key of ['dirty','births','actors','pendingFacts']) value[key] = new Map();
  return value;
}

test('primary close aggregate and real parent ENOTEMPTY both survive', t => {
  const primary = new Error('component close failed');
  const value = owner(t, { key: 'foreignIndex', error: primary });
  writeFileSync(join(value.workParent, 'retained'), 'evidence');
  assert.throws(() => value.close(), error => {
    assert.equal(error.message, 'ENTITY_CLOSE_AND_PARENT_CLEANUP_FAILED');
    assert.equal(error.errors.length, 2);
    assert.equal(error.errors[0].message, 'ENTITY_CLOSE_FAILED');
    assert.equal(error.errors[0].errors[0], primary);
    assert.equal(error.cause, error.errors[0]);
    assert.equal(error.errors[1].code, 'ENOTEMPTY');
    return true;
  });
  assert.equal(existsSync(join(value.workParent, 'retained')), true);
});

test('non-aggregate primary remains exact when parent cleanup succeeds', t => {
  const primary = new Error('frame close failed');
  const value = owner(t, { key: 'frame', error: primary });
  assert.throws(() => value.close(), error => error === primary);
  assert.equal(existsSync(value.workParent), false);
});

test('clean close removes its owned parent and stays idempotent', t => {
  const value = owner(t);
  value.close(); value.close();
  assert.equal(existsSync(value.workParent), false);
});

test('parent-only cleanup failure remains the original filesystem error', t => {
  const value = owner(t);
  writeFileSync(join(value.workParent, 'retained'), 'evidence');
  assert.throws(() => value.close(), error => error.code === 'ENOTEMPTY');
});
