import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
// MR-396: the prompt path (WINDOWS_HELPER_PROMPT_PATH) may be turned on only once every UNFINISHED row tied to it is closed.
const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, '..', '..', '..');
const SRC = path.join(REPO, 'packages', 'core', 'src', 'windows-rotation.ts');
const promptRows = (table) => table.split('\n').filter((l) => /^\| U-\d{4} \| Prompt path: /.test(l)).map((l) => l.split('|')[1].trim());
const flagOn = (src) => { const m = src.match(/export const WINDOWS_HELPER_PROMPT_PATH = (true|false);/); assert.ok(m, 'the flag is declared as a literal'); return m[1] === 'true'; };
/** What stops a release: the flag on while prompt-path rows are open, or an open row with no marker in the source. */
const problems = (src, table, marked = src) => {
  const open = promptRows(table), out = [];
  if (flagOn(src) && open.length > 0) out.push('WINDOWS_HELPER_PROMPT_PATH is true while these prompt-path rows are open: ' + open.join(', '));
  for (const id of open) if (!marked.includes('UNFINISHED(' + id + ')')) out.push(id + ' has no marker in the prompt-path files');
  return out;
};
// Where prompt-path markers live: the rotation, the helper text, and the test stand-in (a coverage row).
const MARKED = ['packages/core/src/windows-rotation.ts', 'packages/core/src/platform.ts', 'packages/core/test/support/f24-standin.mjs'];
test('MR-396: the prompt path stays off while any of its UNFINISHED rows is open', () => {
  const src = fs.readFileSync(SRC, 'utf8'), table = fs.readFileSync(path.join(REPO, 'docs', 'records', 'UNFINISHED.md'), 'utf8');
  assert.deepEqual(problems(src, table, MARKED.map((f) => fs.readFileSync(path.join(REPO, f), 'utf8')).join('\n')), []);
});
test('MR-396: the guard itself (contrast on its own inputs, independent of the live rows)', () => {
  const off = 'export const WINDOWS_HELPER_PROMPT_PATH = false;\n// ' + 'UNFINISHED' + '(U-9001): x', on = off.replace('= false;', '= true;');
  const one = '| U-9001 | Prompt path: example | why | rec | o | t | code | |\n| U-9002 | Other: not prompt path | why | rec | o | t | code | |\n';
  assert.deepEqual(problems(off, one), [], 'flag off, a row open: allowed');
  assert.match(problems(on, one).join(), /true while these prompt-path rows are open: U-9001$/, 'flag on, a row open: refused, naming it');
  assert.deepEqual(problems(on, ''), [], 'flag on, no prompt-path row: allowed');
  assert.match(problems(off.replace('U-9001', 'U-9003'), one).join(), /U-9001 has no marker/, 'an open row without its marker: refused');
});
