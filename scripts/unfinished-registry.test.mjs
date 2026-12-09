import test from 'node:test';
import assert from 'node:assert/strict';
import cp from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
// MR-397: the UNFINISHED registry and its code markers agree (gate69 runs this with scripts/*.test.mjs): every
// UNFINISHED(U-nnnn) marker in a tracked file has a row in docs/records/UNFINISHED.md, every row of Kind "code" has at least
// one marker, ids are unique, and no row targets the version being released. (This line's registry; mr251-port-2 has its own
// copy of the same table, with rows U-0001..U-0008 and scripts/check-unfinished.mjs: the two merge by union of rows.)
const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const REG = 'docs/records/UNFINISHED.md';
const rows = () => fs.readFileSync(path.join(REPO, REG), 'utf8').split('\n').filter((l) => /^\| U-\d{4} \|/.test(l)).map((l) => {
  const c = l.split('|').map((s) => s.trim()); return {id: c[1], title: c[2], target: c[6], kind: c[7]}; });
const markers = () => {
  const files = cp.execFileSync('git', ['-C', REPO, 'ls-files'], {encoding: 'utf8', maxBuffer: 64 * 1024 * 1024}).split('\n').filter(Boolean)
    .filter((f) => f !== REG && f !== 'scripts/unfinished-registry.test.mjs' && !f.startsWith('packages/reference-0.3/') && /\.(m?[jt]s|cjs|py|ps1|sh)$/.test(f));
  const found = new Map();
  for (const f of files) {
    let text; try { text = fs.readFileSync(path.join(REPO, f), 'utf8'); } catch { continue; }
    for (const m of text.matchAll(/UNFINISHED\((U-\d{4})\)/g)) { if (!found.has(m[1])) found.set(m[1], []); found.get(m[1]).push(f); }
  }
  return found;
};
test('MR-397: every UNFINISHED marker has its registry row, every code row its marker', () => {
  const rs = rows(), ms = markers();
  const ids = rs.map((r) => r.id);
  assert.equal(new Set(ids).size, ids.length, 'registry ids are unique: ' + ids.join(', '));
  for (const [id, files] of ms) assert.ok(ids.includes(id), id + ' is marked in ' + files.join(', ') + ' but has no row in ' + REG);
  for (const r of rs.filter((r) => r.kind === 'code')) assert.ok(ms.has(r.id), r.id + ' (' + r.title + ') has no UNFINISHED(' + r.id + ') marker in a tracked file');
});
test('MR-397: no UNFINISHED row targets the version being released', () => {
  const version = JSON.parse(fs.readFileSync(path.join(REPO, 'packages', 'core', 'package.json'), 'utf8')).version;
  assert.match(version, /^\d+\.\d+\.\d+/, 'the core version reads');
  for (const r of rows()) assert.notEqual(r.target, version, r.id + ' targets ' + version + ', the version being released');
});
