// f21 test 23 (SPEC-F21-02 section 5): inspect's scratch folder on Windows, test file C. Skips elsewhere ("needs Windows and
// an NTFS disk"; not a pass). Contrasts: the base head 591acc71 (IT_F21_BASE) and a mutant of the built inspect-owned.js.
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {fileURLToPath} from 'node:url';
import {tracked} from './support/tmp.mjs';
import {mySid, rightsBySid} from '../../core/test/support/win32-acl.mjs';

const WIN = process.platform === 'win32';
const winOnly = {skip: WIN ? false : 'needs Windows and an NTFS disk: runs in the Windows gateway suite at the final head (skips-01 PLAN.md, run W-GW, receipt win-gw/pkg-mcp-gateway.tap)'};
const worker = fileURLToPath(new URL('./support/f21-scratch-worker.mjs', import.meta.url));
const mkroot = (n) => tracked(fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), n + '-'))));
function run(mode, {temp, scratch, mutant, repo}) {
  const env = {...process.env, TEMP: temp, TMP: temp};
  delete env.NODE_TEST_CONTEXT;
  if (mutant) env.IT_F21_MUTANT = mutant; else delete env.IT_F21_MUTANT;
  if (repo) env.IT_F21_REPO = repo; else delete env.IT_F21_REPO;
  const r = spawnSync(process.execPath, ['--conditions=irontrellis-test', worker, mode, scratch], {encoding: 'utf8', env, timeout: 120000});
  try { return JSON.parse(r.stdout.trim().split('\n').at(-1)); } catch { assert.fail('worker: ' + r.stdout + r.stderr); }
}

test('f21 test 23: inspect\'s scratch folder opens private and is removed on Windows', winOnly, (t) => {
  const me = mySid();
  const temp = mkroot('t23'), scratch = mkroot('t23s');
  const o = run('plain', {temp, scratch});
  assert.equal(o.openError, undefined, JSON.stringify(o.openError));
  assert.match(o.name, /^I[1-9a-z][0-9a-z]{0,5}-win[A-Za-z0-9]{6}$/);
  assert.equal(o.under.toLowerCase(), temp.toLowerCase(), 'under TEMP');
  assert.deepEqual(rightsBySid(o.acl), {[me]: 'FA', 'S-1-5-18': 'FA', 'S-1-5-32-544': 'FA', 'S-1-3-4': 'RC'}, 'the four entries of section 3A');
  assert.equal(o.closed, true); assert.equal(o.secondClose, 'silent'); assert.equal(o.existsAfter, false, 'close() removes it');
  const j = run('junction', {temp: mkroot('t23j'), scratch: mkroot('t23js')});
  assert.equal(j.closeError?.detail?.reason, 'WORK_FILE_MISMATCH', 'replaced by a junction before close() ' + JSON.stringify(j));
  assert.equal(j.existsAfter, true, 'the junction stays'); assert.equal(j.targetExists, true, 'its target stays');
  // Contrast: process.getuid() left in removeOwned: the folder is never removed.
  const m = run('plain', {temp: mkroot('t23m'), scratch: mkroot('t23ms'), mutant: 'inspect-getuid'});
  assert.deepEqual(m.mutants.applied, m.mutants.expected); assert.ok(m.mutants.applied.length > 0);
  assert.equal(m.existsAfter, true, 'mutant: the folder is never removed ' + JSON.stringify(m.closeError));
  if (process.env.IT_F21_BASE) {
    const b = run('plain', {temp: mkroot('t23b'), scratch: mkroot('t23bs'), repo: process.env.IT_F21_BASE});
    assert.deepEqual(b.openError?.detail, {reason: 'WORK_SPACE_UNAVAILABLE', token: 'EACCES'}, 'base 591acc71: EACCES (probe P1)');
  } else t.diagnostic('base contrast not run: IT_F21_BASE is not set');
});

// MR-218 item 1: on Windows the cleanup pass of work-file leftovers reads at most 4,096 names of TEMP. When it stops there
// with names left, inspect says so: a NOTICE line on stderr and a `notices` entry in its JSON output, each with the next
// step and the folder. With a quiet TEMP nothing is added. Contrast: 2c9f14e7..33cbef0a stop at the cap silently.
const OPS = fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url));
const HOOKS = new URL('./support/f21-cli-hooks.mjs', import.meta.url).href;
const CLEANUP_NOTICE = {reason: 'WORK_CLEANUP_INCOMPLETE',
  detail: 'Before it made its temporary file, this command looked for folders that stopped commands left in the temporary directory. It stopped after reading 4,096 names there, so the names after them were not checked and such leftovers may remain. The command\'s own result is not affected.',
  nextStep: 'Remove files you no longer need from the folder this notice names (folder), or set TEMP (or TMP, if TEMP is not set) to a less busy directory in your own user profile. Then run the command again: it removes the leftovers it reaches.'};
test('f21 MR-218: inspect reports a cleanup pass that stopped at its name cap, with the next step, on stdout and stderr', winOnly, async () => {
  const {createDemoCase} = await import('../dist/demo.js');
  const home = mkroot('m218c');
  const demo = await createDemoCase(path.join(home, 'demo'));
  demo.owner.close?.();
  const config = JSON.parse(fs.readFileSync(demo.configFile, 'utf8'));
  const inspect = (temp) => {
    const env = {...process.env, TEMP: temp, TMP: temp, F21_BODY_BUDGET_ZERO: '1'};
    delete env.NODE_TEST_CONTEXT;
    const r = spawnSync(process.execPath, ['--import', HOOKS, OPS, 'inspect', '--history', config.historyFile, '--storage', config.storage], {encoding: 'utf8', env, timeout: 300000});
    assert.equal(r.status, 0, 'inspect succeeds: ' + r.stderr);
    return {out: JSON.parse(r.stdout), err: r.stderr.split(/\r?\n/).filter((l) => l !== '')};
  };
  // A busy TEMP: 4,100 names in front of a leftover of a stopped command.
  const busy = mkroot('m218t');
  for (let i = 0; i < 4100; i++) fs.writeFileSync(path.join(busy, 'a' + String(i).padStart(5, '0')), '');
  const dead = (() => { for (;;) { const r = spawnSync(process.execPath, ['-p', 'process.pid'], {encoding: 'utf8'}); const pid = Number(r.stdout.trim()); try { process.kill(pid, 0); } catch (e) { if (e.code === 'ESRCH') return pid; } } })();
  const leftover = path.join(busy, 'W' + dead.toString(36) + '-winZz9999');
  fs.mkdirSync(leftover);
  const b = inspect(busy);
  assert.equal(fs.existsSync(leftover), true, 'guard: the cap was reached (the leftover behind 4,100 names is still there)');
  assert.deepEqual(b.out.notices, [{...CLEANUP_NOTICE, folder: busy}], 'the output names the stopped cleanup and its next step: ' + JSON.stringify(b.out.notices));
  assert.deepEqual(b.err.map((l) => JSON.parse(l)), [{status: 'NOTICE', ...CLEANUP_NOTICE, folder: busy}], 'stderr records it');
  // A quiet TEMP: no notice, and the output is unchanged.
  const quiet = inspect(mkroot('m218q'));
  assert.equal(Object.hasOwn(quiet.out, 'notices'), false, 'no notices key');
  assert.deepEqual(quiet.err, [], 'nothing on stderr');
  fs.rmdirSync(leftover);
});
