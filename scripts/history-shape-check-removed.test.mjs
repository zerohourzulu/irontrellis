// MR-318 (Coordinator, 4 Dec 2026): the H2 G5 shape check (lower-case words, an optional "record N: ") let a history's own
// identifiers into refusal text. Every product surface now uses Core's allow-list (historyReaderText); this guard keeps the old
// check from coming back in any package source (packages/reference-0.3 is frozen and excluded).
import assert from 'node:assert/strict';
import {test} from 'node:test';
import fs from 'node:fs';
import path from 'node:path';
const root = path.resolve(import.meta.dirname, '..', 'packages');
const SHAPE = 'a-z ,()-]{0,120}';
const walk = (d) => fs.readdirSync(d, {withFileTypes: true}).flatMap((e) => e.name === 'node_modules' || e.name === 'dist' || e.name === 'reference-0.3' ? []
  : e.isDirectory() ? walk(path.join(d, e.name)) : /\.(ts|mts|mjs|js)$/.test(e.name) && path.join(d, e.name).includes(path.sep + 'src' + path.sep) ? [path.join(d, e.name)] : []);
test('MR-318: no package source keeps the old shape check for history reader text', () => {
  const found = walk(root).filter((f) => fs.readFileSync(f, 'utf8').includes(SHAPE)).map((f) => path.relative(root, f));
  assert.deepEqual(found, [], 'the old shape check is still in: ' + found.join(', '));
  assert.ok(walk(root).length > 100, 'the scan found the package sources');
});
