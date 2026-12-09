// f19 follow-up (Coordinator MR-126): the Gateway's over-limit history check (anchored-walk.ts checkedChild, role
// "history") must pass the command ledger's charge to readHeldHistoryFormat, so the one 64-byte prefix block is borrowed
// on the command scope. Driven through openChildFile under withCommandBufferAccounting; the scope's peak is the evidence.
// If anchored-walk calls readHeldHistoryFormat(fd) without the charge, nothing is borrowed and the peak is 0: this fails.
import assert from 'node:assert/strict';
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { closeHeld, openChildFile, openRoot } from '../dist/anchored-walk.js';
import { captureCommandBufferInputs, withCommandBufferAccounting } from '../dist/command-buffer-accounting.js';
import { tracked } from './support/tmp.mjs';

const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), 'held-format-charge-'))));
chmodSync(root, 0o700);
let serial = 0;
/** A private directory holding history.jsonl with `content`, opened over a cap below its size: the refusal path. */
const overLimit = (content, cap) => {
  const dir = join(root, 'd' + (serial++));
  mkdirSync(dir, { mode: 0o700 });
  writeFileSync(join(dir, 'history.jsonl'), content, { mode: 0o600 });
  const held = openRoot(dir);
  try {
    const result = withCommandBufferAccounting(() => {
      try { openChildFile(held, 'history.jsonl', cap, 'history'); return { opened: true }; }
      catch (error) { return { error }; }
    });
    return { result, inputs: captureCommandBufferInputs(result) };
  } finally { closeHeld(held); }
};

for (const [label, line] of [
  ['a legacy writer prefix', '{"version":"continuity-portable-file-store/0.2","previousHash":null}\n' + 'x'.repeat(200)],
  ['a format 2 writer prefix', '{"version":"irontrellis-portable-file-store/2","previousHash":null}\n' + 'x'.repeat(200)],
  ['no writer prefix (nested arrays)', '[' + '[],'.repeat(100) + '[]]\n'],
]) {
  test('f19: the over-limit history refusal borrows one 64-byte block on the command ledger: ' + label, () => {
    const size = Buffer.byteLength(line);
    const cap = size - 1;
    const { result, inputs } = overLimit(line, cap);
    assert.equal(result.opened, undefined, 'the history over its cap is refused');
    assert.equal(result.error?.code, 'PRIVATE_FILE_TOO_LARGE', String(result.error?.message));
    assert.equal(result.error.historyLimit, cap, 'every format limit is above this cap, so the cap is the limit');
    assert.equal(inputs.peakBytes, 64, 'the prefix block (64 bytes) is borrowed on the command scope during the refusal');
  });
}
