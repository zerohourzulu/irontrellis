// Edition 2 of the format-1 vector generator (KNOWN-ISSUES 19): it reproduces the frozen conformance/v1 files byte for
// byte, writes nothing into the repository, and differs from the frozen generator only in its declared places.
//
//   pnpm --filter @ramex-labs/irontrellis build
//   node --test conformance/v1-edition2/test/
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync, execFileSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { basename, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('../../../', import.meta.url));
const EDITION = join(ROOT, 'conformance/v1-edition2/generate.mjs');
const FROZEN = join(ROOT, 'conformance/v1/generate.mjs');
const V1 = join(ROOT, 'conformance/v1');
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const run = (...args) => spawnSync(process.execPath, [EDITION, ...args], { cwd: ROOT, encoding: 'utf8' });
const files = (dir) => readdirSync(dir, { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).map((e) => relative(dir, join(e.parentPath, e.name)).split('\\').join('/')).sort();
/** Untracked and modified paths under the parts of the tree a generator run could touch. */
const dirty = () => execFileSync('git', ['status', '--porcelain', '--untracked-files=all', '--', 'conformance/v1', 'conformance/README.md', 'packages/reference-0.2'], { cwd: ROOT, encoding: 'utf8' });
const pinnedHash = (path) => readFileSync(join(ROOT, 'conformance/FROZEN.sha256'), 'utf8').split('\n').map((l) => /^([0-9a-f]{64}) {2}(.+)$/.exec(l)).find((m) => m?.[2] === path)?.[1];

test('--check: a fresh generation equals the frozen conformance/v1 files and README table byte for byte, and leaves no files behind', () => {
  const before = dirty();
  const result = run('--check');
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /^conformance\/v1 is up to date \(\d+ vectors over 7 histories\)\n$/);
  assert.equal(dirty(), before, 'the run left files in conformance/v1 or the legacy fixture directory (the frozen generator leaves .work/ and a .migrated marker)');
});

test('--out: every written file has the bytes of its frozen counterpart (and every frozen output is written)', () => {
  const out = mkdtempSync(join(tmpdir(), 'v1-edition2-out-'));
  try {
    const result = run('--out', out);
    assert.equal(result.status, 0, result.stderr);
    const frozenOutputs = files(V1).filter((f) => f !== 'generate.mjs');
    assert.deepEqual(files(out), [...frozenOutputs, 'README.md'].sort());
    for (const f of frozenOutputs) {
      const bytes = readFileSync(join(out, f));
      assert.equal(sha256(bytes), sha256(readFileSync(join(V1, f))), `${f} differs`);
      assert.equal(sha256(bytes), pinnedHash(`v1/${f}`), `${f} is not the sha256 FROZEN.sha256 records`);
    }
    assert.equal(sha256(readFileSync(join(out, 'README.md'))), sha256(readFileSync(join(ROOT, 'conformance/README.md'))), 'the vector-count table differs');
  } finally { rmSync(out, { recursive: true, force: true }); }
});

test('--check catches a one-byte change in a vector file, and the edition refuses to write conformance/v1', () => {
  const copy = mkdtempSync(join(tmpdir(), 'v1-edition2-against-'));
  try {
    cpSync(V1, copy, { recursive: true });
    const path = join(copy, 'vectors.json');
    const text = readFileSync(path, 'utf8');
    writeFileSync(path, text.replace('TRANSITION_INVALID', 'TRANSITION_INVALIE'));
    const result = run('--check', '--against', copy);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /a fresh generation differs:\n\s+conformance\/v1\/vectors\.json\n/);
  } finally { rmSync(copy, { recursive: true, force: true }); }
  const refused = run('--out', V1);
  assert.notEqual(refused.status, 0);
  assert.match(refused.stderr, /never writes conformance\/v1/);
});

// The frozen generator's lines the edition may replace (its sha256 is pinned, so these numbers are stable).
const ALLOWED = {
  E1: [1, 21], // the header comment
  E2: [22, 39], // imports, options, the scratch directory
  E3: [198, 209], // migrated-v1: the frozen migration as an input, plus the cross-check
  'E4 cleanup': [685, 685], // rmSync(WORK): the scratch directory is removed on exit instead
  'E4 write': [701, 701], // the README write goes to --out
};

/** The changed hunks between two line arrays (LCS), as frozen-side [start, end] (1-based; end < start for a pure insertion). */
function hunks(a, b) {
  const n = a.length, m = b.length, w = m + 1;
  const L = new Uint16Array((n + 1) * w);
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) L[i * w + j] = a[i] === b[j] ? L[(i + 1) * w + j + 1] + 1 : Math.max(L[(i + 1) * w + j], L[i * w + j + 1]);
  const out = [];
  let i = 0, j = 0, open = null;
  const close = () => { if (open) { out.push({ start: open.i + 1, end: i, added: j - open.j }); open = null; } };
  while (i < n || j < m) {
    if (i < n && j < m && a[i] === b[j]) { close(); i++; j++; continue; }
    open ??= { i, j };
    if (j < m && (i === n || L[i * w + j + 1] >= L[(i + 1) * w + j])) j++; else i++;
  }
  close();
  return out;
}

test('the edition is the frozen generator except in the declared places', () => {
  const frozen = readFileSync(FROZEN);
  assert.equal(sha256(frozen), pinnedHash('v1/generate.mjs'), 'the frozen generator is not the pinned one');
  const changed = hunks(frozen.toString('utf8').split('\n'), readFileSync(EDITION, 'utf8').split('\n'));
  const inside = ({ start, end }) => Object.values(ALLOWED).some(([lo, hi]) => (end < start ? start - 1 >= lo - 1 && start <= hi + 1 : start >= lo && end <= hi));
  const outside = changed.filter((h) => !inside(h));
  assert.deepEqual(outside, [], `the edition changes frozen lines outside the declared places: ${JSON.stringify(outside)}`);
  // Every declared place is used (a stale entry would hide nothing, but it would misdescribe the edition).
  for (const [name, [lo, hi]] of Object.entries(ALLOWED)) assert.ok(changed.some(({ start, end }) => (end < start ? start >= lo && start <= hi + 1 : start <= hi && end >= lo)), `${name} is declared but unchanged`);
});

// ---------------------------------------------------------------- --out and the scratch directory (review fixes)

const runEnv = (env, ...args) => spawnSync(process.execPath, [EDITION, ...args], { cwd: ROOT, encoding: 'utf8', env: { ...process.env, ...env } });

test('--out is refused, before anything is written, for a symlink to conformance/v1, a path inside it, a non-empty directory or a symlink', { skip: process.platform === 'win32' && 'symlinks need extra privileges on Windows' }, () => {
  const scratch = mkdtempSync(join(tmpdir(), 'v1-edition2-outguard-'));
  try {
    const before = dirty();
    symlinkSync(V1, join(scratch, 'to-frozen'));
    // A symlink, a symlinked parent, a descendant, a `.` and two `..` forms of the frozen directory.
    for (const out of [join(scratch, 'to-frozen'), join(scratch, 'to-frozen', 'histories'), join(V1, 'not-there', 'deeper'), join(ROOT, 'conformance', 'v1', '.'),
      `${V1}/histories/..`, join(ROOT, 'conformance', 'v1-edition2') + '/../v1']) {
      const r = run('--out', out);
      assert.notEqual(r.status, 0, out);
      assert.match(r.stderr, /never writes conformance\/v1 \(frozen\)/, `${out}: ${r.stderr}`);
    }
    // Other tracked fixture folders (conformance/legacy, packages/reference-0.2), also through `..`, are refused too.
    for (const out of [join(ROOT, 'conformance', 'legacy', 'new-out'), join(ROOT, 'packages', 'reference-0.2', 'tests', 'fixtures', 'out'), `${V1}/../v2/out`]) {
      const r = run('--out', out);
      assert.notEqual(r.status, 0, out);
      assert.match(r.stderr, /never writes (conformance\/v1|into the repository's tracked fixtures)/, `${out}: ${r.stderr}`);
    }
    mkdirSync(join(scratch, 'full'));
    writeFileSync(join(scratch, 'full', 'keep.txt'), 'keep');
    mkdirSync(join(scratch, 'empty'));
    symlinkSync(join(scratch, 'empty'), join(scratch, 'link-to-empty'));
    for (const out of [join(scratch, 'full'), join(scratch, 'link-to-empty')]) {
      const r = run('--out', out);
      assert.notEqual(r.status, 0, out);
      assert.match(r.stderr, /must be a new or empty directory/, `${out}: ${r.stderr}`);
    }
    assert.equal(readFileSync(join(scratch, 'full', 'keep.txt'), 'utf8'), 'keep', 'nothing in a refused --out is touched');
    assert.equal(dirty(), before, 'nothing was written into conformance/v1');
  } finally { rmSync(scratch, { recursive: true, force: true }); }
});

test('a temp directory (TMPDIR) at or inside the repository is refused before anything is made, also through a symlink', { skip: process.platform === 'win32' && 'symlinks need extra privileges on Windows' }, () => {
  const outside = mkdtempSync(join(tmpdir(), 'v1-edition2-tmpguard-'));
  try {
    const before = dirty();
    symlinkSync(join(ROOT, 'packages'), join(outside, 'into-repo'));
    for (const [tmp, where] of [[ROOT, 'the repository'], [join(ROOT, 'conformance'), 'inside the repository'], [join(outside, 'into-repo'), 'inside the repository']]) {
      const out = join(outside, `out-${basename(tmp)}`);
      const r = runEnv({ TMPDIR: tmp }, '--out', out);
      assert.notEqual(r.status, 0, tmp);
      assert.ok(r.stderr.includes(`is ${where}; edition 2 keeps its scratch outside it`), `${tmp}: ${r.stderr}`);
      assert.equal(existsSync(out), false, 'nothing was written');
    }
    assert.equal(dirty(), before, 'nothing in the repository changed');
    assert.equal(readdirSync(ROOT).some((n) => n.startsWith('irontrellis-v1-edition2-')), false, 'no scratch in the repository root');
  } finally { rmSync(outside, { recursive: true, force: true }); }
});

test('a signal stops the run at once and leaves its scratch only in the temp directory; the next run names it and keeps it', { skip: process.platform === 'win32' && 'POSIX signals' }, async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'v1-edition2-tmp-'));
  const out = mkdtempSync(join(tmpdir(), 'v1-edition2-sig-'));
  try {
    const before = dirty();
    // SIGTERM as soon as the run has made its scratch directory: the run ends by the signal; nothing lands in the repository.
    const child = spawn(process.execPath, [EDITION, '--out', join(out, 'a')], { cwd: ROOT, env: { ...process.env, TMPDIR: tmp }, stdio: 'ignore' });
    const deadline = Date.now() + 20_000;
    while (readdirSync(tmp).length < 1) { assert.ok(Date.now() < deadline, 'the run never made its scratch directory'); await new Promise((r) => setTimeout(r, 5)); }
    child.kill('SIGTERM');
    const [code, signal] = await new Promise((r) => child.on('exit', (c, s) => r([c, s])));
    assert.deepEqual([code, signal], [null, 'SIGTERM'], 'SIGTERM stops the run');
    assert.equal(dirty(), before, 'nothing in conformance/v1 or the legacy fixtures');
    const left = readdirSync(tmp);
    assert.equal(left.length, 1, 'the stopped run left its scratch in the temp directory');
    // The next run names it and keeps it, and removes its own on exit.
    const done = runEnv({ TMPDIR: tmp }, '--out', join(out, 'b'));
    assert.equal(done.status, 0, done.stderr);
    assert.ok(done.stderr.includes(`${left[0]} is another run's scratch, or a stopped run's`), done.stderr);
    assert.deepEqual(readdirSync(tmp), left, 'kept, and the completed run removed its own');
  } finally { rmSync(tmp, { recursive: true, force: true }); rmSync(out, { recursive: true, force: true }); }
});
