// f21 (SPEC-F21-02 section 8): shared helpers of the Windows work-file tests (test files A and B).
import assert from 'node:assert/strict';
import cp from 'node:child_process';
import { spawnSyncBounded } from './bounded-child.mjs'; // MR-475 addendum: bounded, the hang named
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {tracked, removeTree} from './tmp.mjs';
import {icacls} from './win32-acl.mjs';
export {aclOf, icacls, mySid, rightsBySid, sys32} from './win32-acl.mjs';

export const WIN = process.platform === 'win32';
/** Off Windows these tests skip with this reason. That skip is not a pass. */
export const winOnly = {skip: WIN ? false : 'needs Windows and an NTFS disk: runs in the Windows core suite at the final head (skips-01 PLAN.md, run W-CORE, receipt win-core/pkg-core.tap)'};
export const worker = fileURLToPath(new URL('./win32-work-worker.mjs', import.meta.url));
/** The base head's checkout for the base contrasts (591acc71), when the runner provides one. */
export const BASE = process.env.IT_F21_BASE;

/** Runs one worker scenario (optionally under mutants or another checkout) and returns its observations. */
export function runWorker(scenario, args = {}, {mutant, repo, env = {}, timeout = 180000} = {}) {
  const childEnv = {...process.env, ...env};
  delete childEnv.NODE_TEST_CONTEXT;
  if (mutant) childEnv.IT_F21_MUTANT = mutant; else delete childEnv.IT_F21_MUTANT;
  if (repo) childEnv.IT_F21_REPO = repo; else delete childEnv.IT_F21_REPO;
  const r = spawnSyncBounded(process.execPath, ['--conditions=irontrellis-test', worker, scenario, JSON.stringify(args)], {encoding: 'utf8', timeout, env: childEnv});
  const line = r.stdout.trim().split('\n').at(-1);
  let out;
  try { out = JSON.parse(line); } catch { assert.fail('worker ' + scenario + ' printed no result (status ' + r.status + ', signal ' + r.signal + '): ' + r.stdout.slice(-2000) + '\n' + r.stderr.slice(-3000)); }
  if (mutant) {
    assert.ok(out.mutants?.applied?.length > 0, 'mutant ' + mutant + ' was applied');
    assert.deepEqual(out.mutants.applied, out.mutants.expected, 'every entry of mutant ' + mutant + ' whose module was loaded was applied');
  }
  return out;
}
/** A fresh test folder under the run's temp folder (NTFS on the VM), removed after the file. Its final path is returned. */
export function mkroot(name) {
  return tracked(fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), name + '-'))));
}
/** Lifts every deny entry this fixture set on a path, so the removal after the file can work. */
export function liftDenials(target, sid) { try { icacls([target, '/remove:d', '*' + sid]); } catch { /* already lifted */ } }
export const listing = (root) => fs.readdirSync(root, {recursive: true}).map(String).sort();
/** The G3 folder pattern on Windows. */
export const WIN_NAME = /^[WREIF][1-9a-z][0-9a-z]{0,5}-win[A-Za-z0-9]{6}$/;
/** The process id of a process that has exited (checked: ESRCH). */
export function deadPid() {
  for (;;) {
    const r = cp.spawnSync(process.execPath, ['-p', 'process.pid'], {encoding: 'utf8'});
    const pid = Number(r.stdout.trim());
    try { process.kill(pid, 0); } catch (e) { if (e.code === 'ESRCH') return pid; }
  }
}
/** A planted folder name of the Windows shape for kind and pid (the six random characters given). */
export const winName = (kind, pid, six = 'Ab12Cd') => kind + pid.toString(36) + '-win' + six;
export {removeTree};
