// f19 (r34 F1, MR-125): the size refusal's format hint (readHeldHistoryFormat, called by the Gateway's over-limit history
// check) reads one small block of line 0 and matches the writers' leading bytes; it never reads or parses the whole line.
// At d13fced8 the function read and JSON-parsed line 0 (up to 8 MiB) outside the ledger: the pathological lines below cost
// hundreds of MiB of heap there, so the heap assertions fail at the parent.
import assert from 'node:assert/strict';
import { chmodSync, closeSync, mkdtempSync, openSync, readFileSync, readSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import v8 from 'node:v8';
import vm from 'node:vm';
import { tracked } from './support/tmp.mjs';

const { readHeldHistoryFormat, lineFormatOf } = await import('../src/store.ts');
v8.setFlagsFromString('--expose-gc');
const gc = vm.runInNewContext('gc');
const dir = tracked(mkdtempSync(join(tmpdir(), 'held-format-')));
chmodSync(dir, 0o700);
const LINE_CAP = 8 * 1024 * 1024;
const MiB = 1024 * 1024;
const BOM = String.fromCharCode(0xfeff);
let serial = 0;
const fileOf = (bytes) => { const path = join(dir, 'h' + (serial++) + '.jsonl'); writeFileSync(path, bytes, { mode: 0o600 }); return path; };
/** One call, measured: heap and array-buffer growth from a collected start, the result, and every view shown to charge. */
const measure = (path) => {
  const fd = openSync(path, 'r');
  try {
    const shown = []; let live = 0;
    const charge = (views) => { shown.push(...views.map((v) => v.byteLength)); live += 1; return () => { live -= 1; }; };
    // The descriptor starts at offset 7 (a sequential read), so a reset to 0 is caught as well as any advance.
    const skipped = readSync(fd, Buffer.alloc(7), 0, 7, null);
    gc(); gc();
    const m0 = process.memoryUsage();
    let result, error;
    try { result = readHeldHistoryFormat(fd, charge); } catch (e) { error = e; }
    const m1 = process.memoryUsage();
    const probe = Buffer.alloc(16);
    const got = readSync(fd, probe, 0, 16, null);
    const bytes = readFileSync(path);
    assert.equal(skipped, Math.min(7, bytes.length));
    assert.deepEqual(probe.subarray(0, got), bytes.subarray(skipped, skipped + 16), 'the descriptor position is still ' + skipped + ' after the call');
    return { result, error, heap: m1.heapUsed - m0.heapUsed, arrayBuffers: m1.arrayBuffers - m0.arrayBuffers, shown, live };
  } finally { closeSync(fd); }
};
const nested = () => { const n = Math.floor((LINE_CAP - 2) / 3); return '[' + '[],'.repeat(n - 1) + '[]' + ']\n'; };

for (const [name, line] of [
  ['nested empty arrays (r34 F1 input)', nested()],
  ['an open version string that never closes', '{"version":"' + 'a'.repeat(LINE_CAP - 14) + '\n'],
  ['a writer prefix of an unknown version, then nested arrays', '{"version":"irontrellis-portable-file-store/9","x":' + '['.repeat(LINE_CAP / 2 - 64) + '\n'],
]) {
  test('f19: a pathological ' + LINE_CAP + '-byte first line (' + name + ') costs under 1 MiB and gives no hint', () => {
    const m = measure(fileOf(line));
    console.log('# f19 ' + name + ': heapUsed ' + (m.heap / MiB).toFixed(3) + ' MiB, arrayBuffers ' + (m.arrayBuffers / MiB).toFixed(3) + ' MiB, shown ' + JSON.stringify(m.shown) + (m.error ? ', threw ' + String(m.error.message).slice(0, 60) : ''));
    assert.ok(m.heap < MiB, 'heap grew ' + m.heap + ' bytes');
    assert.ok(m.arrayBuffers < MiB, 'array buffers grew ' + m.arrayBuffers + ' bytes');
    assert.equal(m.error, undefined, String(m.error?.message));
    assert.equal(m.result, undefined);
    assert.equal(m.shown.length, 1, 'one block is shown to the ledger');
    assert.ok(m.shown[0] > 0 && m.shown[0] <= 4096, 'the block is ' + m.shown[0] + ' bytes');
    assert.equal(m.live, 0, 'the block is released before the call returns');
  });
}

const corpus = new URL('../../../conformance/history-corpus/corpus/irontrellis-1.0.0-rc.2/', import.meta.url);
for (const [label, seed, format] of [
  ['legacy', 'mig-legacy/source.jsonl', 'continuity-event/0.2'],
  ['format 1', 'mig-v1/source.jsonl', 'irontrellis-event/1'],
  ['format 2', 'native/h.jsonl', 'irontrellis-event/2'],
]) {
  test('f19: a real ' + label + ' history gives the same format as the full first-line parse', () => {
    const bytes = readFileSync(new URL(seed, corpus));
    const first = bytes.subarray(0, bytes.indexOf(10)).toString('utf8');
    assert.equal(lineFormatOf(first), format);
    const m = measure(fileOf(bytes));
    assert.equal(m.error, undefined, String(m.error?.message));
    assert.equal(m.result, format);
    // Only the first bytes are read: a line longer than the 8 MiB line cap still names its format.
    assert.equal(measure(fileOf(Buffer.concat([bytes.subarray(0, 64), Buffer.alloc(LINE_CAP + 10, 0x20)]))).result, format);
  });
}

test('f19: near misses of a writer prefix give no hint', () => {
  for (const line of ['', '\n', BOM + '{"version":"irontrellis-portable-file-store/2","previousHash":null}', ' {"version":"irontrellis-portable-file-store/2",',
    '{ "version":"irontrellis-portable-file-store/2",', '{"version":"irontrellis-portable-file-store/2"}', '{"version":"irontrellis-portable-file-store/2"',
    '{"version":"irontrellis-portable-file-store/20",', '{"previousHash":null,"version":"irontrellis-portable-file-store/2"}', '{"version":"continuity-portable-file-store/0.2 ",'])
    assert.equal(measure(fileOf(line)).result, undefined, JSON.stringify(line));
});
