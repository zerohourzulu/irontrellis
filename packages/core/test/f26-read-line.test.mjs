// f26 (MR-268 E): IronTrellis's own approval prompt reads one line from the terminal. The reader used to close itself before
// resolving, and its own close handler then answered "no answer" first: every typed answer was lost on a real console (found
// in the f24 r3 rehearsal on Windows; f24 tests 42/46/60/61 inject a terminal and never ran this reader).
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import {PassThrough} from 'node:stream';

const wr = await import('../src/windows-rotation.ts');

test('f26 E1: a typed line is returned, not "no answer" (CRLF as a Windows console sends it)', async () => {
  const input = new PassThrough();
  const p = wr.readLineFrom(input, 5000);
  setTimeout(() => input.write('1\r\n'), 20);
  assert.equal(await p, '1');
});

test('f26 E2: an answer split across chunks, then more input left unread', async () => {
  const input = new PassThrough();
  const p = wr.readLineFrom(input, 5000);
  setTimeout(() => { input.write('2'); setTimeout(() => input.write('\nlater\n'), 10); }, 10);
  assert.equal(await p, '2');
});

test('f26 E3: end of input and the time limit are "no answer"; contrast: the old order loses a typed line', async () => {
  const ended = new PassThrough();
  const p1 = wr.readLineFrom(ended, 5000);
  setTimeout(() => ended.end(), 10);
  assert.equal(await p1, undefined);
  const silent = new PassThrough();
  const t0 = Date.now();
  assert.equal(await wr.readLineFrom(silent, 150), undefined);
  assert.ok(Date.now() - t0 >= 140, 'waited for the limit');
  // contrast: the pre-fix shape (close before resolve, no settled guard) returns undefined for a typed line
  const {createInterface} = await import('node:readline');
  const old = (input, ms) => new Promise((resolve) => {
    const rl = createInterface({input, terminal: false});
    const done = (v) => { clearTimeout(timer); rl.close(); resolve(v); };
    const timer = setTimeout(() => done(undefined), ms);
    rl.once('line', (l) => done(l)); rl.once('close', () => done(undefined));
  });
  const typed = new PassThrough();
  const p2 = old(typed, 5000);
  setTimeout(() => typed.write('1\r\n'), 10);
  assert.equal(await p2, undefined, 'the old reader lost the typed answer');
});

// MR-268 (2): the contract, end to end. The rotation's prompt path with the REAL reader (no seams.terminal): process.stdin is a
// stream that types "1" and Enter; the answer must reach the request (the stand-in grants it) and the rotation completes.
test('f26 E4: the real reader drives the prompt path to the request (process.stdin, no injected terminal)', async () => {
  const sc = await import('./support/f24-scenarios.mjs');
  const realStdin = Object.getOwnPropertyDescriptor(process, 'stdin');
  const typed = new PassThrough();
  Object.defineProperty(process, 'stdin', {value: typed, configurable: true});
  const timer = setTimeout(() => typed.write('1\r\n'), 300);
  let o;
  try {
    o = await sc.rotate({injected: true, promptPath: true, tty: true, standIn: {approval: 'none', grantOnRequest: true}});
  } finally {
    clearTimeout(timer);
    Object.defineProperty(process, 'stdin', realStdin);
    sc.cleanup();
  }
  assert.equal(o.each[0].children.request, 1, 'the typed answer reached the request: ' + JSON.stringify(o.each[0]));
  assert.ok(o.each[0].ok, 'the rotation completed: ' + JSON.stringify(o.each[0]));
  assert.ok(o.records.some((r) => r.kind === 'approved-once'), 'an approved-once line');
});
