// f26 (MR-268 (1)): the CLI's one terminal reader (askOnTerminal, used by readAnswer) returns the typed answer, and "" at end of
// input (never a hang).
import test from 'node:test';
import assert from 'node:assert/strict';
import {PassThrough} from 'node:stream';
const {askOnTerminal} = await import('../src/upgrade-notice.ts');
async function withStdin(stream, run) {
  const real = Object.getOwnPropertyDescriptor(process, 'stdin');
  Object.defineProperty(process, 'stdin', {value: stream, configurable: true});
  try { return await run(); } finally { Object.defineProperty(process, 'stdin', real); }
}
test('f26 E5: askOnTerminal returns the typed line (CRLF)', async () => {
  const s = new PassThrough(); setTimeout(() => s.write('yes\r\n'), 20);
  assert.equal(await withStdin(s, () => askOnTerminal('? ')), 'yes');
});
test('f26 E6: askOnTerminal at end of input is "" (no hang)', async () => {
  const s = new PassThrough(); setTimeout(() => s.end(), 20);
  assert.equal(await withStdin(s, () => askOnTerminal('? ')), '');
});
test('f26 E7: commands.ts reads its answers through askOnTerminal only', async () => {
  const fs = await import('node:fs'); const src = fs.readFileSync(new URL('../src/commands.ts', import.meta.url), 'utf8');
  assert.doesNotMatch(src, /createInterface/);
  assert.match(src, /const readAnswer = \(prompt: string\): Promise<string> => askOnTerminal\(prompt\);/);
});
