import "../../../scripts/test-runner-only.mjs"; import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, realpathSync, mkdirSync, readFileSync, writeFileSync, openSync, closeSync, rmSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openSessionLoadedReplay } from '../src/session-loaded-replay.ts';
import { encodeLine } from '../src/store.ts';

const history = JSON.parse(readFileSync(new URL('../../../conformance/v2-g3/histories/budget-v2.json', import.meta.url), 'utf8')).slice(0, 5);
function withReplay(body) {
  const root = mkdtempSync(join(realpathSync(tmpdir()), 'r3-loaded-replay-'));
  const work = join(root, 'work'); mkdirSync(work, {mode: 0o700});
  let previous = null;
  const bytes = Buffer.concat(history.map((event, position) => {
    const encoded = encodeLine('irontrellis-event/2', previous, event, position);
    previous = encoded.recordHash; return encoded.bytes;
  }));
  const path = join(root, 'history'); writeFileSync(path, bytes, {mode: 0o600});
  const fd = openSync(path, 'r'); let replay;
  try {
    const opened = openSessionLoadedReplay(fd, {storeOptions: {tempParent: work, bodyBudgetBytes: 0}});
    assert.equal(opened.kind, 'SESSION'); replay = opened.replay;
    body(replay);
  } finally {
    replay?.close(); closeSync(fd);
    assert.deepEqual(readdirSync(work), []);
    rmSync(root, {recursive: true, force: true});
  }
}
test('restored wrapper reaches actual combined mutation port and prepared read', () => withReplay(replay => {
  assert.equal(replay.mutationRows(), history.length);
  const result = replay.withMutation((state, preparedRead) => {
    assert.equal(state.events.length, history.length);
    return preparedRead(view => ({events: view.events.length, hash: view.head.hash}));
  });
  assert.equal(result.events, history.length);
  assert.equal(result.hash, replay.withRead(state => state.head.hash));
}));
test('mutation during an existing borrow poisons the wrapper with original refusal', () => withReplay(replay => {
  let first;
  assert.throws(() => replay.withRead(() => replay.withMutation(() => undefined)), error => {
    first = error; return error.code === 'INVALID_INPUT' && error.detail.field === 'mutationDuringBorrow';
  });
  assert.throws(() => replay.mutationRows(), error => error === first);
}));
test('mutation rejects async result and preserves fail-stop identity', () => withReplay(replay => {
  let first;
  assert.throws(() => replay.withMutation(() => Promise.resolve(1)), error => {
    first = error; return error.code === 'INVALID_INPUT' && error.detail.field === 'asyncCallback';
  });
  assert.throws(() => replay.withRead(() => 0), error => error === first);
}));
