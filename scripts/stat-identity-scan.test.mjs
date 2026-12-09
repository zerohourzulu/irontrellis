// MR-267: a file's identity (dev, ino) is compared exactly. A stat call without { bigint: true } returns them as doubles, and a
// Windows file id above 2^53 (an NTFS sequence number of 32 or more; every ReFS or Dev Drive id) is rounded, so two files can
// compare equal. This scan fails on any .ino or .dev read from a stat that is not bigint, outside the allow-list below.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PACKAGES = path.join(ROOT, 'packages');
// Bundled reference trees are frozen copies of earlier releases (their own support scope; FREEZE-LIST.txt).
const SKIP_PACKAGES = new Set(['reference-0.2', 'reference-0.3']);
const BIG = /bigint\s*:\s*true|\bBIG\b|\bIDENTITY\b|\bstatOptions\b|\bBIGINT_STAT\b|\bBIGINT\b|\boptionalStat\b/;
/** Non-identity or exact-by-construction uses, each with its reason (file, then a substring of the line). */
const ALLOW = [
  ['mcp-gateway/src/anchored-walk.ts', 'lstatSync(held.path)', 'recheckDirectory: the Number stat is taken only when the held dev and ino are non-negative safe integers (exact in both forms); otherwise the bigint stat'],
  ['mcp-gateway/src/anchored-walk.ts', 'n = typeof s.ino === "bigint"', 'bind: a Number stat only when the first stat was a safe-integer Number stat (planFileStat), so both are exact'],
  ['mcp-gateway/src/anchored-walk.ts', 'const s = fstatSync(fd);', 'planFileStat: the Number stat is returned only when dev, ino, size and nlink are safe integers; otherwise the bigint stat'],
];
function* sources(dir) {
  for (const e of fs.readdirSync(dir, {withFileTypes: true})) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) { if (e.name !== 'node_modules' && e.name !== 'dist' && e.name !== 'test') yield* sources(p); }
    else if (/\.(ts|mts|mjs)$/.test(e.name) && !e.name.endsWith('.d.ts')) yield p;
  }
}
export function findings(root = PACKAGES) {
  const out = [];
  for (const pkg of fs.readdirSync(root)) {
    if (SKIP_PACKAGES.has(pkg) || !fs.existsSync(path.join(root, pkg, 'src'))) continue;
    for (const file of sources(path.join(root, pkg, 'src'))) {
      const rel = path.relative(root, file).split(path.sep).join('/');
      const lines = fs.readFileSync(file, 'utf8').split('\n');
      const numberVars = new Map();
      lines.forEach((line, i) => {
        for (const m of line.matchAll(/(?:const|let|var)?\s*\(?\s*([A-Za-z_$][\w$]*|\{[^}]*\})\s*=\s*(?:fs\.)?(?:l|f)?statSync\(([^;]*?)\)(?:\s*[;,)])/g)) {
          if (BIG.test(m[2])) continue;
          if (ALLOW.some(([f, s]) => f === rel && line.includes(s))) continue;
          const target = m[1];
          if (target.startsWith('{')) { if (/\b(ino|dev)\b/.test(target)) out.push(rel + ':' + (i + 1) + ': (ino/dev destructured from a non-bigint stat) ' + line.trim()); }
          else numberVars.set(target, i + 1);
        }
        if (/(?:l|f)?statSync\([^)]*\)\.(ino|dev)\b/.test(line) && !BIG.test(line) && !ALLOW.some(([f, s]) => f === rel && line.includes(s))) out.push(rel + ':' + (i + 1) + ': ' + line.trim());
      });
      for (const [name, at] of numberVars) {
        const re = new RegExp('\\b' + name.replace(/\$/g, '\\$') + '\\??\\.(ino|dev)\\b');
        lines.forEach((line, i) => { if (i + 1 >= at && i + 1 <= at + 40 && re.test(line)) out.push(rel + ':' + (i + 1) + ': ' + name + ' (a non-bigint stat at line ' + at + ') ' + line.trim()); });
      }
    }
  }
  return out;
}
test('MR-267: no .ino or .dev comes from a stat that is not bigint (product sources)', () => {
  const found = findings();
  assert.deepEqual(found, [], found.join('\n'));
});
test('MR-267 contrast: the scan finds a planted number-stat identity, and doubles do round a Windows id', () => {
  const dir = fs.mkdtempSync(path.join(fs.realpathSync(process.env.TMPDIR ?? '/tmp'), 'statscan-'));
  try {
    fs.mkdirSync(path.join(dir, 'pkg', 'src'), {recursive: true});
    fs.writeFileSync(path.join(dir, 'pkg', 'src', 'a.ts'), 'const s = lstatSync(p);\nif (s.ino === held.ino) unlinkSync(p);\nconst t = lstatSync(p, { bigint: true });\nif (t.ino === 1n) {}\n');
    const f = findings(dir);
    assert.equal(f.length, 1, f.join('\n'));
    assert.match(f[0], /pkg\/src\/a\.ts:2: s/);
  } finally { fs.rmSync(dir, {recursive: true, force: true}); }
  // two NTFS-like ids that differ below double precision (sequence 0x2b, measured on Windows 11, 2 Dec 2026)
  const a = 0x002b00000003c8a9n, b = a + 1n;
  assert.notEqual(a, b);
  assert.equal(Number(a + 0n) === Number(a), true);
  const ra = Number(0x2b0000000003c8a9n), rb = Number(0x2b0000000003c8a9n + 1n);
  assert.equal(ra, rb, 'a double cannot tell these two ids apart');
});
