// f24 (SPEC-F24-06, MR-195..MR-210): publishing a witnessed key rotation on Windows while history.jsonl is open (X1), and the
// operator approval of the helper that does it. Each test is named by its number in the spec's section 4 table. A test marked
// Windows runs the real helper child (Windows PowerShell from System32) and skips elsewhere with the reason "needs Windows";
// a test that needs the elevated CI job or the founder script is a named skip with that reason. A skip is not a pass. Every
// contrast is a source mutant (support/f24-mutants.mjs) run in a worker, and asserts the behaviour it names: a file, a byte,
// an identity, a child process, a witness statement or a refusal.
//
// The real-Windows publication tests run with an approval given through the test seam (seams "approved"): before the
// elevated CI job exists nothing can write the HKLM approval store, so the helper's own gate is replaced for them and the
// parent is given the approval it would read (SPEC-F24-06 A6; the gate itself is tests 40, 48, 52 and 63).
import nodeTest from 'node:test';
import assert from 'node:assert/strict';
import cp from 'node:child_process';
import { spawnSyncBounded } from './support/bounded-child.mjs'; // MR-475 addendum: bounded, the hang named
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath, pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
import {syncBuiltinESMExports} from 'node:module';

// Every test here is bounded (Coordinator, 10 Dec 2026): node:test's own default is no limit, and some waits in this file and its
// scenarios have none of their own (a holder's or observer's exit, a fake witness's reply), so one stall could hold the Windows
// job past its 240 minutes, and a cancelled job stops the release runner. 16 minutes: above the 15-minute bound of one worker
// (work()), far below the job's. A test's own timeout, where it gives one, stands.
const BOUND_MS = 16 * 60_000;
const test = (name, a, b) => typeof a === 'function' ? nodeTest(name, {timeout: BOUND_MS}, a) : nodeTest(name, {timeout: BOUND_MS, ...a}, b);
test.after = nodeTest.after;

const sc = await import('./support/f24-scenarios.mjs');
test.after(() => sc.cleanup());
const {rotate, cliText, tmp} = sc;
const wr = await import('../src/windows-rotation.ts');
const platform = await import('../src/platform.ts');
const {setWindowsRotationSeamsForTests} = await import('#test-seams');
const {note, record, realIdLines, SID, OTHER_SID, MACHINE, COMPUTER, standIn} = await import('./support/f24-standin.mjs');

const WIN = process.platform === 'win32';
const winOnly = {skip: WIN ? false : 'needs Windows (the real helper child): runs in the Windows core suite at the final head (skips-01 PLAN.md, run W-CORE, receipt win-core/pkg-core.tap)'};
const offWindows = {skip: WIN ? 'Linux and macOS only' : false};
// MR-358: no elevated Windows CI job exists at the final head; the elevated cases run in the f24 founder package (r3l), Builder part.
const ELEVATED = {skip: 'needs an elevated Windows token: runs in the f24 founder package r3l, Builder part, at the final head (skips-01 PLAN.md F-ELEV; receipt C:\\it\\f24-founder-report.txt); not counted until it has run'};
const founder = (item) => ({skip: 'needs the founder script at the console, ' + item + ' (SPEC-F24-06 section 8.4): runs in the f24 founder package r3l at the final head (skips-01 PLAN.md F-FOUNDER; receipt C:\\it\\f24-founder-report.txt); not counted until it has run'});
// MR-359: what "elevated" needs here. The approval step (platform.ts WINDOWS_APPROVAL_STEP_TEXT) checks only
// IsInRole(Administrator) on its own token and shows no window, so the elevated full token of a scheduled task with LogonType S4U
// and RunLevel Highest (no desktop, session 0) satisfies tests 51, 53, 56 and 70. The Windows core suite runs that way at the
// final head (skips-01 PLAN.md W-CORE, as itagent); without such a token these tests skip with that reason.
const SYS32 = path.join(process.env.SystemRoot ?? 'C:\\Windows', 'System32');
const ELEVATED_TOKEN = WIN && /S-1-16-12288|S-1-16-16384/.test(cp.spawnSync(path.join(SYS32, 'whoami.exe'), ['/groups'], {encoding: 'latin1'}).stdout ?? '');
const elevatedRun = {skip: ELEVATED_TOKEN ? false : 'needs an elevated Windows token (an administrator token; no desktop needed): runs in the itagent pass of the Windows core suite (S4U task, RunLevel Highest) at the final head (skips-01 PLAN.md, run W-CORE itagent pass, receipt win-core/pkg-core.tap); skipped in the itrunner pass by design'};
// MR-360: the reverse, for the cases that need a standard (non-elevated) token: the itrunner pass (S4U task, RunLevel Limited).
const standardRun = {skip: WIN && !ELEVATED_TOKEN ? false : WIN ? 'needs a standard (non-elevated) token: runs in the itrunner pass of the Windows core suite (S4U task, RunLevel Limited) at the final head (skips-01 PLAN.md, run W-CORE itrunner pass, receipt win-core-itrunner/pkg-core.tap); skipped in the itagent pass by design' : 'needs Windows with a standard token: runs in the itrunner pass of the Windows core suite (skips-01 PLAN.md W-CORE)'};
const RECORD_FOLDER_SDDL = {it: 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;BU)', rd: 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a3;;;BU)(A;OIIO;FR;;;BU)(A;OIIO;0x12019d;;;CO)(A;OIIO;0x12019d;;;OW)'};
/** Owner and DACL of a folder as Windows writes them, and of an SDDL as Windows would store it (one canonical form for both). */
function ownerAndAccess(folder, sddl) {
  const ps = path.join(SYS32, 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const cmd = "$s='Owner, Access'; (Get-Acl -LiteralPath $env:F24_DIR).GetSecurityDescriptorSddlForm($s); $d=[Security.AccessControl.DirectorySecurity]::new(); $d.SetSecurityDescriptorSddlForm($env:F24_SDDL); $d.GetSecurityDescriptorSddlForm($s)";
  const out = spawnSyncBounded(ps, ['-NoProfile', '-NonInteractive', '-Command', cmd], {env: {...process.env, F24_DIR: folder, F24_SDDL: sddl}, encoding: 'latin1'}, 60_000).stdout.split(/\r?\n/).filter(Boolean);
  return {actual: out[0], expected: out[1]};
}
const mySid = () => cp.spawnSync(path.join(SYS32, 'whoami.exe'), ['/user', '/fo', 'csv', '/nh'], {encoding: 'latin1'}).stdout.split(',').map((f) => f.trim().replace(/^"(.*)"$/, '$1')).find((f) => /^S-1-[0-9-]+$/.test(f));
const APPROVALS = 'HKLM\\SOFTWARE\\IronTrellis\\WindowsHelper\\Approvals';
const reg = (args) => cp.spawnSync(path.join(SYS32, 'reg.exe'), [...args, '/reg:64'], {encoding: 'latin1'});
/** The approval step's key for (account, path): sha256 of "account\npath" (WINDOWS_APPROVAL_STEP_TEXT). */
const approvalKey = (account, scope) => APPROVALS + '\\' + sha(Buffer.from(account + '\n' + scope, 'utf8'));
/** The values of one approval record under HKLM (reg.exe query), or undefined when the key is absent. */
function regValues(key) {
  const r = reg(['query', key]);
  if (r.status !== 0) return undefined;
  const v = {};
  for (const line of r.stdout.split(/\r?\n/)) { const m = /^\s{4}(\S+)\s{4}REG_SZ\s{4}(.*)$/.exec(line); if (m) v[m[1]] = m[2]; }
  return v;
}
/** Puts the machine back as it was: HKLM\SOFTWARE\IronTrellis and %ProgramData%\IronTrellis removed when this test made them, and
 * the test's own approval keys removed in any case. */
function machineGuard(t, keys) {
  const keyExisted = reg(['query', 'HKLM\\SOFTWARE\\IronTrellis']).status === 0;
  const pd = path.join(process.env.ProgramData ?? 'C:\\ProgramData', 'IronTrellis'), pdExisted = fs.existsSync(pd);
  t.after(() => {
    for (const k of keys) reg(['delete', k, '/f']);
    if (!keyExisted) reg(['delete', 'HKLM\\SOFTWARE\\IronTrellis', '/f']);
    if (!pdExisted) fs.rmSync(pd, {recursive: true, force: true});
  });
}
/** A real history in a fresh folder (the approval step needs a file it can identify). */
async function realHistory() {
  const {createLocalOwner, createLocalDomain} = await import('../src/owner.ts');
  const historyFile = path.join(sc.tmp('f24e-'), 'history.jsonl');
  const owner = await createLocalOwner({historyFile, domain: createLocalDomain(), owner: 'ops', controller: 'ops', now: Date.now});
  await owner.flush(); owner.close();
  return {historyFile, scope: fs.realpathSync.native(historyFile)};
}
/** The approval step started as the product starts it (runWindowsApprovalStep), with its text changed: the contrasts. */
function mutatedStep(text, arg, temp) {
  const ps = path.join(SYS32, 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  return spawnSyncBounded(ps, ['-NoProfile', '-NonInteractive', '-NoLogo', '-Command', text, wr.approvalArgumentFile(arg, temp)], {cwd: SYS32, env: {SystemRoot: process.env.SystemRoot, TEMP: temp, TMP: temp}, windowsHide: true, encoding: 'latin1', timeout: 120000}).status;
}
const WORKER = fileURLToPath(new URL('./support/f24-worker.mjs', import.meta.url));
const sha = (b) => createHash('sha256').update(b).digest('hex');
/** The environment of a child test run: this run's, without the runner's own context (the child reports in plain text). */
// MR-301 re-run: a child this file starts (a worker, or a whole test file under a mutant) can be ended, or fail, before its own
// cleanup; its TEMP is a folder this file made, so what it leaves is removed with this file's folders (cleanup()).
const ownedTemp = (env) => { const t = sc.tmp('f24c-'); env.TEMP = t; env.TMP = t; env.TMPDIR = t; return env; };
const childEnv = () => { const env = {...process.env}; delete env.NODE_TEST_CONTEXT; return ownedTemp(env); };

/** One scenario in a worker, under the named mutants (comma-separated); asserts every entry was applied. */
function work(args, mutant, scenario = 'rotate', timeout = 900000, {allowThrown = false} = {}) {
  const env = ownedTemp({...process.env});
  delete env.NODE_TEST_CONTEXT;
  if (mutant) env.IT_F24_MUTANT = mutant; else delete env.IT_F24_MUTANT;
  const started = Date.now();
  const r = cp.spawnSync(process.execPath, ['--conditions=irontrellis-test', WORKER, scenario, JSON.stringify(args)], {encoding: 'utf8', timeout, env, maxBuffer: 64 * 1024 * 1024});
  if (r.error?.code === 'ETIMEDOUT' || r.signal !== null) {
    // The worker was ended at the guard before its own cleanup: its folders are removed with this file's.
    for (const name of fs.readdirSync(os.tmpdir())) { const p = path.join(os.tmpdir(), name); if (/^f24/.test(name) && fs.statSync(p).mtimeMs >= started - 1000) sc.adopt(p); }
    return {timedOut: true, signal: r.signal};
  }
  const line = r.stdout.trim().split('\n').at(-1);
  let out;
  try { out = JSON.parse(line); } catch { assert.fail('worker ' + scenario + ' printed no result (status ' + r.status + '): ' + r.stdout.slice(-2000) + '\n' + r.stderr.slice(-3000)); }
  if (!allowThrown) assert.equal(out.thrown, undefined, 'the scenario threw: ' + JSON.stringify(out.thrown) + ' ' + (out.stack ?? ''));
  if (mutant) {
    assert.ok(out.mutants?.applied?.length > 0, 'mutant ' + mutant + ' was applied');
    assert.deepEqual(out.mutants.applied.sort(), out.mutants.expected.sort(), 'every entry of mutant ' + mutant + ' whose module was loaded was applied');
  }
  return out;
}
const blocked = (e, token, stage, msg = '') => {
  assert.ok(e !== undefined, 'a refusal ' + msg);
  assert.equal(e.code, 'READ_UNAVAILABLE', JSON.stringify(e));
  assert.equal(e.reason, 'ROTATION_PUBLICATION_BLOCKED', JSON.stringify(e));
  assert.equal(e.token, token, JSON.stringify(e));
  assert.equal(e.stage, stage, JSON.stringify(e));
  assert.equal(e.mayHaveCommitted, false);
};
const published = (o) => {
  assert.equal(o.error, undefined, JSON.stringify(o.error));
  assert.ok(o.history.bytes > o.base.bytes, 'the history grew by the batch');
  assert.equal(o.fence, false, 'no fence');
  assert.ok(o.sealed !== undefined, 'the sealed publication was read');
  assert.equal(o.history.ino, o.sealed.inode, 'the name holds the sealed publication file');
  assert.equal(o.history.birthtimeNs, o.sealed.birthtimeNs, 'with its sealed creation time');
  assert.ok(!o.listing.some((f) => f.includes('.rotation.pending.json')), 'no record, copy or trial file is left: ' + o.listing);
};
const unchanged = (o) => {
  assert.equal(o.history.sha, o.base.sha, 'the history bytes are unchanged');
  assert.equal(o.history.ino, o.base.ino, 'the history file is the original');
};
/** R13: the history unchanged, the record kept, the armed copy complete at its name, no fence. */
const notReplaced = (o) => {
  unchanged(o);
  assert.ok(o.record !== undefined, 'the sealed record is kept');
  assert.ok(o.armed !== undefined && o.armed.firstByte !== 0, 'the armed copy is complete at its name: ' + JSON.stringify(o.armed));
  assert.equal(o.fence, false, 'no fence');
};
const INJ = {injected: true};

// ---------------------------------------------------------------- tests 1 to 13: the publication, on Windows
test('f24 test 1: publishes while this process holds the history', winOnly, async () => {
  const o = await rotate({});
  published(o);
  // MR-301 (O): the run records into a fresh test-owned record folder, so the account's record file is created once, through the
  // helper's record-create (MR-230 N5), before the rotation's own calls.
  assert.deepEqual(o.children, {approval: 2, check: 2, 'record-create': 1, publish: 1});
  // Contrast (base): the plain rename of 2c9f14e7 at the publication: the history unchanged, the armed copy still there.
  const m = work({}, 'plain-rename');
  assert.ok(m.error !== undefined, 'mutant: refused');
  unchanged(m);
  assert.ok(m.armed !== undefined, 'mutant: the armed copy is still there');
});

test('f24 test 2: publishes while a second process holds it (Node readers r and r+); the held descriptor keeps the original bytes', winOnly, async () => {
  const o = await rotate({holders: [{kind: 'node-r', target: 'history'}, {kind: 'node-r+', target: 'history'}], heldReader: true});
  published(o);
  assert.equal(o.heldRead, o.base.sha, 'the old descriptor returns exactly the original bytes');
  const m = work({holders: [{kind: 'node-r', target: 'history'}, {kind: 'node-r+', target: 'history'}]}, 'plain-rename');
  unchanged(m);
});

test('f24 test 3: publishes with a holder that shares deletion', winOnly, async () => {
  const o = await rotate({holders: [{kind: 'net-RWD', target: 'history'}]});
  published(o);
  const m = work({holders: [{kind: 'net-RWD', target: 'history'}]}, 'plain-rename');
  unchanged(m);
});

test('f24 test 4: readers never see a gap or a prefix', winOnly, async () => {
  const o = await rotate({observer: true, rotations: 20});
  assert.ok(o.each.every((e) => e.ok), JSON.stringify(o.each.find((e) => !e.ok)));
  assert.ok(o.observer.reads >= 200, 'reads: ' + o.observer.reads);
  assert.equal(o.observer.missing, 0, 'never a missing name');
  assert.equal(o.observer.partial, 0, 'never a partial line');
  assert.equal(o.observer.notPrefix, 0, 'every read is the original or a later complete file of the same history (a prefix of the final one, at a line end)');
  // Contrast two-step (design B, with a 200 ms gap): an ENOENT. Contrast append-in-place (design C1): another length.
  const b = work({observer: true, rotations: 3}, 'two-step');
  assert.ok(b.observer.missing > 0, 'two-step: a reader found no history: ' + JSON.stringify(b.observer));
  const c = work({observer: true, rotations: 1}, 'append-in-place');
  assert.ok(c.observer.partial > 0, 'append-in-place: a reader saw a prefix of the batch (a cut line)');
  // MR-227 L5: every read is a whole published state, not only a line-end prefix of the final file.
  // MR-301 (O): a rotation publishes a whole state and then appends its key-change checkpoint, so the published state (recorded at
  // the publication's 'replaced' cut, right after the rename, once per rotation) is a whole state a reader may see too.
  assert.equal(o.published?.length, 20, 'the publication cut was seen once per rotation: ' + o.published?.length);
  assert.equal(o.observer.notState, 0, 'every read is the history before the rotations, a published state, or after one of them: ' + JSON.stringify({notState: o.observer.notState, publishedOnly: o.observer.publishedOnly}));
  // The contrast needs a reader to land between the mutant's two appends; on Windows one rotation did not always give it one
  // (re-run dc2adb0d: 2 distinct states), so it is repeated, at most five times, until a read lands there.
  let l;
  for (let i = 0; i < 5; i += 1) { l = work({observer: true, rotations: 1}, 'append-whole-lines'); if (l.observer.notState > 0) break; }
  assert.ok(l.observer.notState > 0 && l.observer.partial === 0, 'append-whole-lines: whole lines, yet a reader saw a file between two states: ' + JSON.stringify(l.observer));
});

test('f24 test 5: a holder without delete sharing until the deadline', winOnly, async () => {
  const o = await rotate({holders: [{kind: 'net-RW', target: 'history'}]});
  blocked(o.error, 'EBUSY', 'publication');
  assert.equal(o.error.systemError, 32);
  notReplaced(o);
  assert.ok(o.children.publish >= 2, 'at least 2 children: ' + o.children.publish);
  assert.ok(o.ms >= 10000 && o.ms <= 10000 + 15000 + 6000, 'refused between 10 s and 10 s plus one child limit (and the checks): ' + o.ms);
  const m = work({holders: [{kind: 'net-RW', target: 'history'}]}, 'busy-not-transient');
  assert.equal(m.children.publish, 1, 'busy-not-transient: exactly 1 child');
});

test('f24 test 6: after test 5, a write is refused as promised, then the rerun publishes the same armed copy', winOnly, async () => {
  const o = await rotate({holders: [{kind: 'net-RW', target: 'history'}], then: 'write-and-rerun'});
  blocked(o.error, 'EBUSY', 'publication');
  assert.equal(o.write.reason, 'ROTATION_PENDING', JSON.stringify(o.write));
  assert.ok(o.rerun.ok, JSON.stringify(o.rerun));
  assert.ok(o.rerun.sameArmedCopy, 'published from the same armed copy (same file id)');
  const m = work({holders: [{kind: 'net-RW', target: 'history'}], then: 'rerun'}, 'discard-on-refusal');
  assert.ok(!m.rerun.ok || !m.rerun.sameArmedCopy, 'discard-on-refusal: the rerun cannot publish the copy: ' + JSON.stringify(m.rerun));
});

test('f24 test 7: a holder that lets go after 500 ms', winOnly, async () => {
  const o = await rotate({holders: [{kind: 'net-RW', target: 'history', releaseAfterArmedMs: 2500}]});
  published(o);
  assert.ok(o.children.publish > 1, 'more than 1 child: ' + o.children.publish);
  const m = work({holders: [{kind: 'net-RW', target: 'history', releaseAfterArmedMs: 2500}]}, 'no-retry');
  blocked(m.error, 'EBUSY', 'publication', 'no-retry');
});

test('f24 MR-336: a holder without delete sharing during preparation: the copy is armed, only the publication is blocked (R13)', winOnly, async () => {
  // SPEC-H1-01 addendum: the guard is the publish child's alone; the check child keeps the read-attributes open with full sharing.
  const o = await rotate({holders: [{kind: 'net-RW', target: 'history'}]});
  assert.ok(o.children.check >= 1 && o.children.publish >= 1, 'the preparation passed its check and the publication ran: ' + JSON.stringify(o.children));
  blocked(o.error, 'EBUSY', 'publication');
  notReplaced(o);
  // Contrast: the guard in check mode as well (the 124c1695 helper): the preparation itself is refused and nothing is armed.
  const m = work({holders: [{kind: 'net-RW', target: 'history'}]}, 'guard-in-check');
  blocked(m.error, 'EBUSY', 'preparation', 'guard-in-check');
  assert.equal(m.children.publish ?? 0, 0, 'guard-in-check: no publish child');
  assert.equal(m.armed, undefined, 'guard-in-check: no armed copy');
});

test('f24 test 8: a holder without delete sharing on the armed copy', winOnly, async () => {
  const o = await rotate({preset: 'holdArmed'});
  blocked(o.error, 'EBUSY', 'publication');
  assert.equal(o.error.systemError, 32);
  assert.ok(o.children.publish >= 2);
  const m1 = work({preset: 'holdArmed'}, 'busy-not-transient');
  assert.equal(m1.children.publish, 1);
  const m2 = work({preset: 'holdArmed'}, 'armed-open-is-21');
  assert.equal(m2.children.publish, 1, 'armed-open-is-21: exactly 1 child');
  blocked(m2.error, 'OTHER', 'publication', 'armed-open-is-21');
});

test('f24 test 9: PowerShell missing at preparation', winOnly, async () => {
  const o = await rotate({fakeSystemRoot: 'preparation'});
  blocked(o.error, 'EPERM', 'preparation');
  assert.equal(o.statements, 0, 'the fake witness received 0 rotation statements');
  assert.equal(o.record, undefined, 'no record');
  assert.ok(!o.listing.some((f) => f.includes('.rotation.pending.json')), 'no copy and no trial file');
  const m = work({fakeSystemRoot: 'preparation'}, 'no-preflight,gate-after-check');
  assert.equal(m.statements, 1, 'no-preflight: 1 statement');
  assert.ok(m.record !== undefined, 'no-preflight: a record');
});

test('f24 test 10: constrained language mode at preparation', founder('item 1 (PB4: AppLocker and machine-level constrained language mode)'), () => {});

test('f24 test 11: PowerShell lost between preparation and publication', winOnly, async () => {
  const o = await rotate({fakeSystemRoot: 'publication'});
  blocked(o.error, 'EPERM', 'publication');
  assert.ok(o.withheld !== undefined && o.withheld.firstByte === 0, 'the copy is still withheld (first byte 0): ' + JSON.stringify(o.withheld));
  assert.equal(o.armed, undefined, 'not armed');
  const m = work({fakeSystemRoot: 'publication'}, 'no-second-check');
  assert.ok(m.armed !== undefined, 'no-second-check: the .armed name exists');
});

test('f24 test 12 (MR-227 L5): a planted program, module and profile are never run', winOnly, async () => {
  const plant = fs.mkdtempSync(path.join(os.tmpdir(), 'f24plant-')), marker = path.join(plant, 'ran.txt');
  const say = "Set-Content -LiteralPath '" + marker.replace(/'/g, "''") + "' -Value ";
  fs.copyFileSync(process.execPath, path.join(plant, 'powershell.exe'));
  for (const m of ['Microsoft.PowerShell.Utility', 'Microsoft.PowerShell.Management', 'Microsoft.PowerShell.Security']) {
    fs.mkdirSync(path.join(plant, 'Modules', m), {recursive: true});
    fs.writeFileSync(path.join(plant, 'Modules', m, m + '.psm1'), say + "'module " + m + "'\r\n");
  }
  fs.mkdirSync(path.join(plant, 'Documents', 'WindowsPowerShell'), {recursive: true});
  for (const p of ['profile.ps1', 'Microsoft.PowerShell_profile.ps1']) fs.writeFileSync(path.join(plant, 'Documents', 'WindowsPowerShell', p), say + "'profile'\r\n");
  const saved = {PATH: process.env.PATH, Path: process.env.Path, PSModulePath: process.env.PSModulePath, USERPROFILE: process.env.USERPROFILE};
  Object.assign(process.env, {PATH: plant + ';' + (saved.PATH ?? saved.Path ?? ''), PSModulePath: path.join(plant, 'Modules') + ';' + (saved.PSModulePath ?? ''), USERPROFILE: plant});
  try {
    const o = await rotate({});
    published(o);
    assert.equal(fs.existsSync(marker), false, 'nothing planted ran: ' + (fs.existsSync(marker) ? fs.readFileSync(marker, 'utf8') : ''));
    // MR-228(2), erratum E2: the planted powershell.exe (a copy of node, which ends with status 9 on -NoProfile) is in the
    // child's working folder. The product starts the absolute System32 program and never gets status 9; the bare-name
    // mutant, started in that folder, picks the planted program.
    process.env.IT_F24_PLANT_CWD = plant;
    const p = await rotate({preset: 'spawnSpy'});
    published(p);
    const ps = p.spyCalls.filter((c) => /powershell/i.test(c.file));
    assert.ok(ps.length > 0 && ps.every((c) => path.isAbsolute(c.file) && c.status !== 9), 'the product never starts the planted program: ' + JSON.stringify(ps.map((c) => [c.file, c.status])));
    const b = work({preset: 'spawnSpy'}, 'bare-name-planted-cwd');
    assert.ok(b.spyCalls?.some((c) => c.file === 'powershell.exe' && c.cwd === plant && c.status === 9), 'bare-name-planted-cwd: the planted program ran: ' + JSON.stringify((b.spyCalls ?? []).map((c) => [c.file, c.cwd, c.status])));
    assert.notEqual(b.ok, true, 'bare-name-planted-cwd: no publication through the planted program');
  } finally {
    delete process.env.IT_F24_PLANT_CWD;
    for (const [k, v] of Object.entries(saved)) if (v === undefined) delete process.env[k]; else process.env[k] = v;
    fs.rmSync(plant, {recursive: true, force: true});
  }
});
test('f24 test 12: the only program, its start, and nothing ambient', winOnly, async () => {
  const o = await rotate({preset: 'spawnSpy'});
  published(o);
  const ps = path.join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const helper = o.spyCalls.filter((c) => !/\\(icacls|whoami)\.exe$/i.test(c.file));
  assert.equal(helper.length, 6, 'two approval reads, one record-create (fresh record folder), two checks, one publish: ' + JSON.stringify(helper.map((c) => c.file)));
  const text = helper[0].args.at(-1);
  for (const c of helper) {
    assert.equal(c.file, ps, 'the absolute System32 PowerShell');
    assert.notEqual(c.shell, true);
    assert.equal(c.cwd, path.join(process.env.SystemRoot, 'System32'));
    assert.deepEqual(c.args.slice(0, 4), ['-NoProfile', '-NonInteractive', '-NoLogo', '-Command']);
    assert.equal(c.args.length, 5);
    assert.equal(c.args[4], text, 'the same helper text in every call');
    assert.ok(c.env.every((k) => ['PSModulePath', 'SystemRoot', 'TEMP', 'TMP'].includes(k) || k.startsWith('IRX_')), 'only the pinned environment: ' + c.env);
    assert.ok(!c.args.slice(0, 4).some((a) => a.includes(path.sep)), 'no path in an argument');
    assert.equal(fs.existsSync(c.temp), false, 'the private TEMP is gone when the command ends');
  }
  assert.deepEqual(o.children, {approval: 2, check: 2, 'record-create': 1, publish: 1});
  const b = work({preset: 'spawnSpy'}, 'bare-name');
  assert.ok(b.spyCalls.some((c) => c.file === 'powershell.exe'), 'bare-name: the program is named without its path');
  const e = work({preset: 'spawnSpy'}, 'ambient-env');
  assert.ok(e.spyCalls.some((c) => c.env.some((k) => /^path$/i.test(k))), 'ambient-env: the parent environment reached the child');
  const t = work({preset: 'spawnSpy'}, 'no-private-temp');
  assert.ok(t.spyCalls.filter((c) => /powershell/i.test(c.file)).every((c) => !c.env.includes('TEMP')), 'no-private-temp: no TEMP given');
});

test('f24 test 13: paths are data', winOnly, async (t) => {
  // A folder name that ends PowerShell with status 7 if it is ever evaluated as code (no ':' or '\\' can be in a Windows name).
  const marker = 'a$(exit 7)b';
  const names = ['with space', "an'apostrophe", '$(x)', 'a' + String.fromCharCode(96) + 'tick', 'amp&ersand', 'nön-ascii', marker];
  for (const folder of names) {
    const o = await rotate({folder});
    published(o);
  }
  const deep = 'd'.repeat(60) + path.sep + 'e'.repeat(60) + path.sep + 'f'.repeat(60) + path.sep + 'g'.repeat(60);
  // MR-302 (1): every path the helper and Node open is over 260 characters here: the history, its folder, the armed copy and the
  // trial files (the history's folder), the approval read's own open of the history (IRX_SCOPE_OPEN), and the record folder, the
  // record file the helper creates (record-create) and Node appends to.
  const longRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'f24lr-'));
  t.after(() => fs.rmSync(longRoot, {recursive: true, force: true}));
  const longRecords = path.join(longRoot, deep, 'operator-records');
  const long = await rotate({folder: deep, records: longRecords});
  assert.ok(long.historyFile.length > 260, 'a path over 260 characters: ' + long.historyFile.length);
  assert.ok(longRecords.length > 260, 'a record folder over 260 characters: ' + longRecords.length);
  // The name holds the file this rotation was prepared from, so ROTATION_FILE_CHANGED can no longer be reached (it was, when the
  // approval read could not open a long path and gave no id lines).
  assert.notEqual(long.error?.detail?.reason, 'ROTATION_FILE_CHANGED', JSON.stringify(long.error));
  published(long);
  assert.equal(long.children['record-create'], 1, 'the record file was created through the helper in the long folder: ' + JSON.stringify(long.children));
  assert.ok(fs.readdirSync(longRecords).some((n) => /^S-1-[0-9-]+\.jsonl$/.test(n)), 'the account\'s record file exists in the long record folder: ' + fs.readdirSync(longRecords));
  // MR-351 row 16: the long run's own outcomes, not only an absence: the approval read of the long history gave an exact id (a
  // verdict with check 0; null, no verdict at all, is the plain-path failure), and every record line reached the file over the long
  // path (the writer refused none; its covered and used lines are there).
  assert.deepEqual(long.idVerdict, {check: 0}, 'the approval read of the long history gave an exact id: ' + JSON.stringify(long.idVerdict));
  assert.equal(long.recordRefused, undefined, 'no record line of the long run was refused: ' + JSON.stringify(long.recordRefused));
  assert.ok(long.recordKinds.includes('covered') && long.recordKinds.includes('used'), 'the covered and used lines are in the long record file: ' + long.recordKinds);
  // Contrasts: the plain path in the approval read is the old failure, named; the plain record path makes no record file.
  const so = work({folder: deep, records: path.join(longRoot, 'so', deep, 'operator-records')}, 'scope-open-plain');
  // MR-339: since MR-308 (M4/M6) an approval is bound to the full volume serial the approval read reports; with the plain path the
  // read gives no id lines, so the binding refuses the approval at preparation, before the old FILE_CHANGED check is reached.
  assert.equal(so.error?.token, 'HELPER_NOT_APPROVED', 'scope-open-plain: refused at preparation, no approval binds: ' + JSON.stringify(so.error));
  assert.equal(so.error?.stage, 'preparation');
  assert.equal(so.idVerdict, null, 'scope-open-plain: the approval read gave no id lines for the history');
  assert.notEqual(long.idVerdict, undefined, 'the field is reported');
  const rcRecords = path.join(longRoot, 'rc', deep, 'operator-records');
  const rc = work({folder: deep, records: rcRecords}, 'record-create-plain');
  // MR-351 row 16: the contrast is observed at the operation, not only afterwards: the create ran and the writer itself saw it fail.
  assert.ok(rc.children['record-create'] >= 1, 'record-create-plain: the create was attempted: ' + JSON.stringify(rc.children));
  assert.ok(rc.recordRefused?.some((r) => r.reason === 'CREATE_FAILED'), 'record-create-plain: the writer saw the create fail: ' + JSON.stringify(rc.recordRefused));
  assert.ok(!fs.existsSync(rcRecords) || !fs.readdirSync(rcRecords).some((n) => n.endsWith('.jsonl')), 'record-create-plain: no record file over the plain long path');
  const cased = await rotate({openAs: 'History.JSONL'});
  published(cased);
  assert.ok(cased.listing.includes('history.jsonl') && !cased.listing.includes('History.JSONL'), 'still named history.jsonl: ' + cased.listing);
  const p = work({folder: marker}, 'paths-in-text');
  assert.ok(p.error !== undefined, 'paths-in-text: the name is evaluated and ends the helper (refused): ' + JSON.stringify(p.error));
  const d = work({folder: deep}, 'dotnet-open');
  assert.ok(d.error !== undefined, 'dotnet-open: the long path is refused');
  const c = work({openAs: 'History.JSONL'}, 'typed-base-name');
  assert.ok(c.listing.includes('History.JSONL'), 'typed-base-name: the listing shows History.JSONL: ' + c.listing);
});

// ---------------------------------------------------------------- tests 14 to 27: the outcome, the retry and the refusals
test('f24 test 14 (MR-281 5): renamed, then a failing exit: the outcome is not established, the fence stays', async () => {
  // MR-281 5 (SPEC-F26B-03 design 6) replaces SPEC-F24-06's "the names decide": "replaced" needs the child's own status 0.
  const o = await rotate({...INJ, standIn: {publish: [{rename: true, status: 2400005}]}});
  assert.ok(o.error !== undefined, 'not reported as published: ' + JSON.stringify(o.error));
  assert.equal(o.fence, true, 'the fence stays');
  // The publication refuses with mayHaveCommitted (store.ts); the command then reports the fence it left (ROTATION_BATCH_INCOMPLETE).
  assert.ok((o.error.reason === 'ROTATION_FILE_CHANGED' && o.error.mayHaveCommitted === true) || o.error.reason === 'ROTATION_BATCH_INCOMPLETE', JSON.stringify(o.error));
  assert.equal(o.history.ino, o.sealed.inode, 'the name holds the complete file (kept as evidence)');
  const m = work({...INJ, standIn: {publish: [{rename: true, status: 2400005}]}}, 'trust-exit-code');
  assert.notEqual(m.fence, true, 'trust-exit-code: the rename is ignored and no fence is kept');
});
test('B2 (SPEC-F26B-03): class 36 from the helper is ID_NOT_EXACT at either stage; a failed id check on the approval read refuses before any prompt', async () => {
  const c = await rotate({...INJ, standIn: {check: [3600003]}});
  blocked(c.error, 'ID_NOT_EXACT', 'preparation');
  assert.ok(c.error.message.includes('Windows did not give an exact file id for the history file'), c.error.message);
  const p = await rotate({...INJ, standIn: {publish: [3600002]}});
  blocked(p.error, 'ID_NOT_EXACT', 'publication');
  notReplaced(p);
  const g = await rotate({...prompting, standIn: {approval: {records: [], id: {check: '2', vol64: '1', tagged: '1', vol: '1', ino: '1'}}}, answers: ['1']});
  blocked(g.error, 'ID_NOT_EXACT', 'preparation');
  assert.equal((g.prompts ?? []).length, 0, 'no prompt is shown');
  assert.equal(g.children.request, undefined, 'no request');
  // MR-301 (3): on Windows the id lines come from the REAL helper's approval read of this history (the same B2 check the product
  // makes), so the publication's IRX_VOL64 is the file's own; elsewhere the stand-in's literal lines.
  const ok = await rotate({...INJ, standIn: {approval: {records: [{}], id: process.platform === 'win32' ? 'real' : {check: '0', vol64: '1', tagged: '0', vol: '1', ino: '1'}}}});
  assert.equal(ok.error, undefined, 'an exact id check in the NTFS form lets the rotation run: ' + JSON.stringify(ok.error));
  // Partial narrowing (known issue 128): an exact id in the ReFS form (tagged) is refused at preparation, before any prompt,
  // request, witness or publication.
  const refs = await rotate({...prompting, standIn: {approval: {records: [{}], id: {check: '0', vol64: '1', tagged: '1', vol: '1', ino: '1'}}}, answers: ['1']});
  blocked(refs.error, 'ID_NOT_EXACT', 'preparation');
  assert.equal((refs.prompts ?? []).length, 0, 'no prompt is shown');
  assert.equal(refs.children.request, undefined, 'no request');
  assert.equal(refs.children.publish, undefined, 'nothing is published');
});

test('Known issue 128 (partial narrowing): a LATER approval read in the prompt path that reports a ReFS-form id refuses before any witness work, the history unchanged', async () => {
  const plain = {check: '0', vol64: '1', tagged: '0', vol: '1', ino: '1'}, tagged = {...plain, tagged: '1'};
  // The read after the prompt (before this request's grant is recorded) reports the tagged form.
  const a = await rotate({...prompting, standIn: {approval: 'none', grantOnRequest: true, ids: [plain, tagged]}, answers: ['1']});
  blocked(a.error, 'ID_NOT_EXACT', 'preparation');
  assert.equal(a.prompts.length, 1, 'the prompt was shown (the first read was plain)');
  assert.equal(a.statements, 0, 'no rotation statement was sent to the witness');
  assert.equal(a.records.find((r) => r.kind === 'approved-once'), undefined, 'the grant is not recorded as accepted');
  unchanged(a);
  // Only the fresh read after the grant is recorded (the third) reports the tagged form; the read that begins the preparation is
  // plain again, so this case fails without that read's own check.
  const b = await rotate({...prompting, standIn: {approval: 'none', grantOnRequest: true, ids: [plain, plain, tagged, plain]}, answers: ['1']});
  blocked(b.error, 'ID_NOT_EXACT', 'preparation');
  assert.equal(b.statements, 0, 'no rotation statement was sent to the witness');
  unchanged(b);
  // What the words allow (known issue 128): here the approval given at the prompt was already recorded, and the refusal says so.
  assert.ok(b.records.some((r) => r.kind === 'approved-once'), 'the approval given at the prompt is recorded');
  assert.ok(b.error.message.includes('An approval given at the prompt may already be recorded.'), b.error.message);
  assert.ok(!/Nothing was changed/.test(b.error.message), 'the refusal does not claim that nothing was changed');
  // Only the read that begins the preparation (the fourth) reports the tagged form.
  const d = await rotate({...prompting, standIn: {approval: 'none', grantOnRequest: true, ids: [plain, plain, plain, tagged, plain]}, answers: ['1']});
  blocked(d.error, 'ID_NOT_EXACT', 'preparation');
  assert.equal(d.statements, 0, 'no rotation statement was sent to the witness');
  unchanged(d);
  // Contrast: every read plain, the same prompt path rotates. P14: on Windows the id lines are the REAL helper's read of this
  // history (as the NTFS-form contrast above, MR-301 (3)), so the publication's volume serial is the file's own; elsewhere 'plain'.
  const c = await rotate({...prompting, standIn: {approval: 'none', grantOnRequest: true, ids: [process.platform === 'win32' ? 'real' : plain]}, answers: ['1']});
  assert.equal(c.error, undefined, JSON.stringify(c.error));
});

test('f24 test 15: exit 0, nothing renamed: OTHER, unchanged, no fence', async () => {
  const o = await rotate({...INJ, standIn: {publish: [{status: 0}]}});
  blocked(o.error, 'OTHER', 'publication');
  notReplaced(o);
  const m = work({...INJ, standIn: {publish: [{status: 0}]}}, 'trust-exit-code');
  assert.equal(m.fence, true, 'trust-exit-code: check 4 fails and the fence appears');
});

test('f24 test 16: a third file at the history name: fence, ROTATION_PUBLICATION_CHANGED', async () => {
  const o = await rotate({...INJ, standIn: {publish: [{third: true, status: 0}]}});
  assert.ok(['ROTATION_PUBLICATION_CHANGED', 'ROTATION_BATCH_INCOMPLETE'].includes(o.error.reason), 'the post-replace failure path as today: ' + JSON.stringify(o.error));
  assert.equal(o.fence, true);
  const m = work({...INJ, standIn: {publish: [{third: true, status: 0}]}}, 'neither-is-not-replaced');
  assert.equal(m.fence, false, 'neither-is-not-replaced: no fence');
});

test('f24 test 17: the armed copy renamed to a third name: fence, never "the rotation stays prepared"', async () => {
  const o = await rotate({...INJ, standIn: {publish: [{elsewhere: true, status: 0}]}});
  assert.ok(['ROTATION_PUBLICATION_CHANGED', 'ROTATION_BATCH_INCOMPLETE'].includes(o.error.reason), 'the post-replace failure path as today: ' + JSON.stringify(o.error));
  assert.equal(o.fence, true);
  const m = work({...INJ, standIn: {publish: [{elsewhere: true, status: 0}]}}, 'one-name-outcome');
  assert.equal(m.error.reason, 'ROTATION_PUBLICATION_BLOCKED', 'one-name-outcome: a refusal that claims the copy is prepared');
  assert.equal(m.armed, undefined, 'one-name-outcome: while the armed name is missing');
});

test('f24 test 18: the name swapped while the child starts: CHANGED, no fence, the other file intact', winOnly, async () => {
  const o = await rotate({preset: 'swapBeforePublish'});
  assert.equal(o.error.reason, 'ROTATION_PUBLICATION_CHANGED', JSON.stringify(o.error));
  assert.equal(o.fence, false, 'no fence');
  assert.equal(o.history.sha, o.otherSha, "the other file's bytes are intact");
  assert.ok(o.armed !== undefined, 'the armed copy is at its name');
  const m = work({preset: 'swapBeforePublish'}, 'no-target-check');
  assert.notEqual(m.history.sha, m.otherSha, 'no-target-check: the other file is overwritten');
});

test('f24 test 19: the time limit', winOnly, async () => {
  const o = work({}, 'timeout-300');
  blocked(o.error, 'OTHER', 'publication', 'a publish child past its limit is killed');
  notReplaced(o);
  const m = work({}, 'timeout-300,no-timeout');
  assert.equal(m.error, undefined, 'no-timeout: the child runs to its end and publishes: ' + JSON.stringify(m.error));
});

test('f24 test 20: the status table, the retry schedule and the deadline', async (t) => {
  // The pause list of replaceFileSync's own schedule (platform.ts, unchanged): an always-busy rename, its pauses recorded.
  const pauses = [];
  assert.throws(() => platform.replaceFileSync('a', 'b', {platform: 'win32', rename: () => { throw Object.assign(new Error('busy'), {code: 'EBUSY'}); }, sleep: (ms) => pauses.push(ms)}), (e) => e.code === 'EBUSY');
  await t.test('publish child class 22: the pause list of replaceFileSync, then EBUSY', async () => {
    const o = await rotate({...INJ, virtualClock: true, standIn: {publish: [2200032]}});
    blocked(o.error, 'EBUSY', 'publication');
    assert.deepEqual(o.pauses, pauses);
    assert.equal(o.error.systemError, 32);
    assert.ok(!o.error.message.replaceAll(o.error.path, '<path>').includes('32'), 'no message contains the number (the history path taken out: a temp path may contain 32)');
  });
  await t.test('slow children of 3 s that exit 22 stop at the 10 s deadline (at most 4 children)', async () => {
    const o = await rotate({...INJ, virtualClock: true, childMs: 3000, standIn: {publish: [2200032]}});
    blocked(o.error, 'EBUSY', 'publication');
    assert.ok(o.children.publish <= 4, 'children: ' + o.children.publish);
    const m = work({...INJ, virtualClock: true, childMs: 3000, standIn: {publish: [2200032]}}, 'pause-only-budget');
    assert.ok(m.children.publish > 4, 'pause-only-budget: more than 4 slow children: ' + m.children.publish);
  });
  await t.test('the check child: twice 22 then 0 proceeds; always 22 is EBUSY at preparation', async () => {
    const o = await rotate({...INJ, virtualClock: true, standIn: {check: [2200032, 2200032, 0]}});
    published(o);
    const p = await rotate({...INJ, virtualClock: true, standIn: {check: [2200032]}});
    blocked(p.error, 'EBUSY', 'preparation');
    assert.equal(p.statements, 0);
    const m = work({...INJ, virtualClock: true, standIn: {check: [2200032, 2200032, 0]}}, 'check-not-retried');
    blocked(m.error, 'EBUSY', 'preparation', 'check-not-retried');
    assert.equal(m.children.check, 1);
    assert.equal(m.statements, 0);
  });
  await t.test('class 26: EACCES, 1 attempt; class 24 with error 87: OTHER, never ENOTSUP; class 20 and a start error: EPERM, 1 attempt; status 1: OTHER', async () => {
    for (const [status, token, attempts] of [[2600005, 'EACCES', 1], [2400087, 'OTHER', 1], [2000000, 'EPERM', 1], [{status: null, error: 'ENOENT'}, 'EPERM', 1], [1, 'OTHER', 1]]) {
      const o = await rotate({...INJ, standIn: {publish: [status]}});
      blocked(o.error, token, 'publication', JSON.stringify(status));
      assert.equal(o.children.publish, attempts);
      if (typeof status === 'number' && status > 100000) assert.equal(o.error.systemError, status % 100000);
    }
  });
});

test('f24 test 21: the build floor', async () => {
  const o = await rotate({...INJ, release: '10.0.14393'});
  blocked(o.error, 'ENOSYS', 'preparation');
  assert.deepEqual(o.children, {}, '0 children');
  const m = work({...INJ, release: '10.0.14393'}, 'no-build-test');
  assert.ok((m.children.approval ?? 0) >= 1, 'no-build-test: a child');
});

test('f24 test 22: off Windows nothing new runs', offWindows, async () => {
  const o = await rotate({preset: 'spawnSpy'});
  assert.equal(o.error, undefined, JSON.stringify(o.error));
  assert.deepEqual(o.children, {}, 'no helper child');
  assert.deepEqual(o.spyCalls, [], '0 processes');
  assert.deepEqual(o.recordKinds, [], 'no operator record');
  const m = work({preset: 'spawnSpy'}, 'gate-removed');
  assert.ok(m.error !== undefined || Object.keys(m.children).length > 0, 'gate-removed: the Windows branch runs (a start is attempted or the rotation refused): ' + JSON.stringify(m.error));
});

test('f24 test 23: the writer killed around the replace', winOnly, async (t) => {
  // The six existing kill points run in test 28 ("a witnessed rotation exposes only the original or complete batch when its
  // writer dies"). Here: killed before the publish child (the name holds the original, then resume publishes) and after it.
  for (const [cut, done] of [['rotation-publication-complete', false], ['rotation-publication-replaced', true]]) {
    const o = work({killAt: cut}, undefined, 'killed');
    assert.ok(o.killed, cut + ': the writer was killed at the cut');
    assert.equal(o.atKill.historyIsOriginal, !done, cut + ': the name holds ' + (done ? 'the complete file' : 'the original'));
    assert.ok(o.resumed.ok, cut + ': resume settles: ' + JSON.stringify(o.resumed));
    assert.equal(o.resumed.history.ino, o.sealed.inode, cut + ': resume published the sealed file');
  }
  // Contrast two-step: killed in its gap, the name is missing.
  const m = work({killAt: 'f24-two-step-gap'}, 'two-step', 'killed');
  assert.equal(m.atKill.nameExists, false, 'two-step: the name is missing');
  t.diagnostic('the parent-check contrast (no-parent-check) is not producible: libuv puts every child in a job object that ends it with its parent (probe PB7), so a helper left alive after its parent cannot be made without a detached start');
});

test('f24 test 24: the creation time is restored', winOnly, async () => {
  const o = await rotate({waitBeforeRotateMs: 3000, holders: [{kind: 'node-r', target: 'history'}], heldReader: true});
  published(o);
  const altered = await rotate({alterCreationAtArmed: true});
  blocked(altered.error, 'OTHER', 'publication', 'a prepared copy whose creation time changed after the seal (class 21)');
  notReplaced(altered);
  const m1 = work({holders: [{kind: 'node-r', target: 'history'}]}, 'no-restore');
  assert.equal(m1.fence, true, 'no-restore: check 4 fails and the fence file appears');
  const m3 = work({alterCreationAtArmed: true}, 'restore-to-read-value');
  assert.equal(m3.fence, true, 'restore-to-read-value: the altered copy is published and check 4 fences');
  assert.equal(m3.history.ino, m3.sealed.inode);
});

test('f24 test 25: reopen after publication: no finding', winOnly, async () => {
  const o = work({killAt: 'rotation-publication-replayed'}, undefined, 'killed');
  assert.equal(o.reopen.error, undefined, 'a fresh open while the record still exists has no rotation finding: ' + JSON.stringify(o.reopen.error));
  const m = work({killAt: 'rotation-publication-replayed'}, 'no-restore,no-check4-birth', 'killed');
  assert.match((m.reopen.error?.message ?? '') + ' ' + (m.resumed?.error?.message ?? ''), /does not match the file in the sealed publication/, 'no-restore: the finding on open: ' + JSON.stringify([m.reopen, m.resumed?.error]));
});

test('f24 test 26: nothing is left behind', winOnly, async () => {
  const base = ['.temp', 'history.jsonl', 'history.jsonl.head', 'history.jsonl.owner-key.json', 'history.jsonl.owner-key.owner_1.retired.json', 'history.jsonl.owner-next-key.json', 'history.jsonl.state', 'history.jsonl.state.journal', 'history.jsonl.witness.json'];
  const ok = await rotate({});
  assert.deepEqual(ok.listing.filter((f) => !f.includes('.bundle.json')), base, 'after test 1: the Linux list');
  const busy = await rotate({holders: [{kind: 'net-RW', target: 'history'}]});
  assert.ok(busy.listing.every((f) => !/\.trial-/.test(f)), 'after test 5: no trial file');
  const pre = await rotate({fakeSystemRoot: 'preparation'});
  assert.ok(pre.listing.every((f) => !f.includes('.rotation.pending.json')), 'after test 9: nothing');
  const m = work({}, 'trial-plain-files');
  assert.ok(m.listing.some((f) => /\.trial-/.test(f)), 'trial-plain-files: trial files remain: ' + m.listing);
});

test('f24 test 27: the refusal on the command surfaces, at both stages', async () => {
  const rows = Object.entries(wr.ROTATION_BLOCKED_TEXT);
  for (const [token, row] of rows) {
    for (const stage of ['preparation', 'publication']) {
      if ((stage === 'publication' ? row.publication : row.preparation) === undefined) continue;
      const extra = token === 'HELPER_REFUSED' ? {refusedBy: {operator: 'op', account: 'HOST\\op', at: '2026-11-29 18:50:11 -08:00 (Pacific Standard Time)'}}
        : token === 'HELPER_PROMPT_DECLINED' ? {promptDeclined: {account: 'HOST\\op', at: '2026-11-29 18:50:11 -08:00 (Pacific Standard Time)'}} : {};
      const e = wr.rotationBlocked(token, stage, 'C:\\h\\history.jsonl', extra);
      const text = await cliText(e);
      const detail = e.detail;
      const expect = wr.rotationBlockedText(detail);
      assert.ok(text.startsWith('error: READ_UNAVAILABLE [ROTATION_PUBLICATION_BLOCKED] — ' + expect.sentence + ' ' + expect.effect + '\n'), token + ' ' + stage + ': ' + text);
      assert.ok(text.includes('Next: ' + expect.nextStep), token + ' ' + stage);
      assert.ok(!/did not answer|may have written/i.test(text), token + ' ' + stage);
      const json = JSON.parse(await cliText(e, ['owner', 'rotate-key', '--json'], true));
      assert.equal(json.error.context.reason, 'ROTATION_PUBLICATION_BLOCKED');
      assert.equal(json.error.context.token, token);
      assert.equal(json.error.context.stage, stage);
      assert.equal(json.error.nextStep, expect.nextStep);
      assert.equal(json.error.outcome, expect.effect);
      assert.equal(expect.effect, token === 'ID_NOT_EXACT' && stage === 'preparation' ? wr.ID_NOT_EXACT_PREP_EFFECT : wr.ROTATION_BLOCKED_EFFECT[stage], token + ' ' + stage + ': the stage\'s effect (known issue 128: the id refusal at preparation has its own)');
    }
  }
  // The same through a real rotation (injected child), at publication.
  const o = await rotate({...INJ, standIn: {publish: [2600005]}});
  blocked(o.error, 'EACCES', 'publication');
  const raw = work({...INJ, standIn: {publish: [2600005]}}, 'raw-error');
  assert.equal(raw.error.mayHaveCommitted, true, 'raw-error: mayHaveCommitted true');
  const one = wr.rotationBlocked('EACCES', 'publication', 'C:\\h\\history.jsonl');
  assert.ok(!one.message.includes('no key rotation was sent'), 'the publication text never says no rotation was sent');
  const m = work({...INJ, standIn: {publish: [2600005]}}, 'one-text');
  assert.ok(m.error.message.includes('no key rotation was sent to any witness') && m.statements === 1, 'one-text: the effect says no rotation was sent although the fake witness holds one');
});

// ---------------------------------------------------------------- tests 28 to 39
const X1_FILES = ['two-phase-rotation.test.mjs', 'f5-twin.test.mjs', 'f5-q-rotation-memo.test.mjs'];
test('f24 test 28: the 31 tests of X1 pass on Windows', winOnly, () => {
  // win-suite-r3final-core.tap: two-phase-rotation 16 and the f5 files 15, each failing with the EPERM rename at the base.
  const dir = fileURLToPath(new URL('.', import.meta.url));
  const run = (mutant) => spawnSyncBounded(process.execPath, ['--conditions=irontrellis-test', '--test-reporter=spec', '--import', pathToFileURL(path.join(dir, 'support', 'f24-mutant-hook.mjs')).href, '--test', '--test-concurrency=1', ...X1_FILES.map((f) => path.join(dir, f))],
    {encoding: 'utf8', timeout: 3600000, cwd: path.join(dir, '..'), env: {...childEnv(), IRONTRELLIS_TEST_WINDOWS_HELPER_APPROVED: '1', ...(mutant ? {IT_F24_MUTANT: mutant} : {})}, maxBuffer: 256 * 1024 * 1024});
  const r = run();
  const fails = (r.stdout.match(/^# fail (\d+)/m) ?? r.stdout.match(/ℹ fail (\d+)/))?.[1];
  assert.equal(fails, '0', 'the X1 files pass: ' + r.stdout.split('\n').filter((l) => /^not ok|✖/.test(l)).slice(0, 40).join('\n'));
  const b = run('plain-rename');
  assert.notEqual((b.stdout.match(/ℹ fail (\d+)/) ?? [])[1], '0', 'base (plain rename): they fail');
});

test('f24 test 29: held and fresh readers after a failed check 4', winOnly, () => {
  // "a post-replacement I/O failure retains the sealed evidence and fences fresh and held readers": its own contrast; it runs in
  // test 28's set (two-phase-rotation.test.mjs) unchanged.
  const dir = fileURLToPath(new URL('.', import.meta.url));
  const r = spawnSyncBounded(process.execPath, ['--conditions=irontrellis-test', '--test-reporter=spec', '--test', '--test-name-pattern=post-replacement I/O failure', path.join(dir, 'two-phase-rotation.test.mjs')],
    {encoding: 'utf8', timeout: 1800000, cwd: path.join(dir, '..'), env: {...childEnv(), IRONTRELLIS_TEST_WINDOWS_HELPER_APPROVED: '1'}});
  assert.match(r.stdout, /ℹ pass 1/, r.stdout.slice(-3000));
  assert.match(r.stdout, /ℹ fail 0/);
});

// MR-359: FAT32, exFAT and a loopback SMB share are made on the VM for the Windows run by skips-01/scripts/f24-t30-disks.ps1
// (elevated; it prints the three folders below); the test itself needs no elevation. ReFS and Dev Drive stay in r3l's Builder part.
const T30 = {FAT32: process.env.IRONTRELLIS_TEST_F24_FAT32, exFAT: process.env.IRONTRELLIS_TEST_F24_EXFAT, SMB: process.env.IRONTRELLIS_TEST_F24_SMB};
test('f24 test 30: a disk that cannot (FAT32, exFAT, SMB; ReFS and Dev Drive in r3l)', {skip: WIN && T30.FAT32 && T30.exFAT && T30.SMB ? false : 'needs Windows with a FAT32 and an exFAT virtual disk and a loopback SMB share: runs in the itagent pass of the Windows core suite at the final head after skips-01/scripts/f24-t30-disks.ps1 (PLAN.md W-CORE step 0; IRONTRELLIS_TEST_F24_FAT32, _EXFAT, _SMB; not set in the itrunner pass); ReFS and Dev Drive run in r3l'}, async () => {
  // MR-411: on each disk, what an operator does with a history there: (1) make one there, (2) verify read-only a history made on
  // NTFS and copied there (a stick, a share), (3) rotate such a copy, (4) record an override in the copy's disposition log (beside
  // the history: its lock is a hard link). Each disk's outcome is pinned: FAT32 and exFAT have no hard links, so making a history
  // and the disposition log's lock are refused NO_HARD_LINKS in plain words, and rotating a copy is the rotation's own refusal at
  // preparation (ID_NOT_EXACT: no exact file id); the SMB share (NTFS behind it) makes a history and records the override, and its
  // rotation is the rotation's own ENOTSUP refusal at preparation (a network share cannot prove the publication).
  // Raw errno text in any refusal fails the test. The disks are checked to be what they claim (DriveFormat; the share is a UNC path).
  const {createLocalOwner, createLocalDomain, verifyHistory} = await import('../src/owner.ts');
  const {appendIntent} = await import('../src/dispositions.ts');
  const NOTICE = 'TEST NOTICE: f24 test 30.';
  const intent = {path: 'verify --accept-missing-anchor-entries', readOnly: false, noticeId: 'verify.accept-missing-anchor-entries/1', noticeText: NOTICE,
    noticeSha256: '0x' + createHash('sha256').update(NOTICE, 'utf8').digest('hex'), reason: 'f24 test 30 disposition on this disk', args: []};
  const RAW_ERRNO = /\b(EISDIR|EPERM|EACCES|ENOTSUP|EINVAL|EIO|ENOSYS|EXDEV|EBUSY)\b|illegal operation|operation not permitted/;
  // rotate: the token of the rotation's own refusal at preparation (ID_NOT_EXACT: the volume gives no exact file id, as FAT32 and
  // exFAT do not; ENOTSUP: the disk cannot replace an open file), or NO_HARD_LINKS.
  const EXPECT = {FAT32: {format: 'FAT32', made: 'NO_HARD_LINKS', rotate: 'ID_NOT_EXACT', disposition: 'NO_HARD_LINKS'}, exFAT: {format: 'exFAT', made: 'NO_HARD_LINKS', rotate: 'ID_NOT_EXACT', disposition: 'NO_HARD_LINKS'}, SMB: {format: 'UNC', made: 'made', rotate: 'ENOTSUP', disposition: 'made'}};
  const formatOf = (folder) => folder.startsWith('\\\\') ? 'UNC' : spawnSyncBounded(path.join(SYS32, 'WindowsPowerShell', 'v1.0', 'powershell.exe'), ['-NoProfile', '-NonInteractive', '-Command', "[IO.DriveInfo]::new('" + path.parse(folder).root + "').DriveFormat"], {encoding: 'latin1', windowsHide: true}, 60_000).stdout.trim();
  const caught = async (fn) => { try { return {ok: await fn()}; } catch (e) { return {error: sc.errorView(e)}; } };
  const plain = (e, what) => assert.doesNotMatch(e.message, RAW_ERRNO, what + ': no raw errno text in the refusal: ' + e.message);
  const noLinks = (e, what) => {
    assert.ok(e !== undefined, what + ': refused NO_HARD_LINKS');
    assert.ok(['KEY_UNAVAILABLE', 'DISPOSITION_LOG_UNAVAILABLE'].includes(e.code), what + ': ' + JSON.stringify(e));
    assert.equal(e.reason, 'NO_HARD_LINKS', what + ': ' + JSON.stringify(e));
    assert.match(e.message, /this disk cannot hold hard links/, what);
    assert.equal(typeof e.detail?.errno, 'string', what + ': the raw errno is kept in detail');
    plain(e, what);
  };
  const makeHistory = async (historyFile) => { const o = await createLocalOwner({historyFile, domain: createLocalDomain(), owner: 'ops', controller: 'ops', now: Date.now}); try { await o.flush(); } finally { o.close(); } return true; };
  // The NTFS original that (2) copies: made once in this account's temp folder.
  const original = path.join(sc.tmp('f24t30src-'), 'history.jsonl');
  await makeHistory(original);
  const seen = {};
  for (const [disk, folder] of Object.entries(T30)) {
    const want = EXPECT[disk];
    assert.equal(formatOf(folder), want.format, disk + ': the disk is what it claims: ' + folder);
    const root = fs.mkdtempSync(path.join(folder, 'f24t30-'));
    try {
      // (1) A history made on this disk.
      const here = path.join(root, 'made', 'history.jsonl'); fs.mkdirSync(path.dirname(here));
      const made = await caught(() => makeHistory(here));
      // (2) The NTFS history's folder copied here and verified read-only, as copied.
      const copy = path.join(root, 'verified'); fs.cpSync(path.dirname(original), copy, {recursive: true});
      const ver = await caught(() => verifyHistory(path.join(copy, 'history.jsonl')));
      // (4) An override recorded in that copy's disposition log, at its default place beside the history.
      const disp = await caught(() => appendIntent(path.join(copy, 'history.jsonl.dispositions.jsonl'), intent, {keyUnavailable: 'read-only path, no key loaded'}).line.seq);
      // (3) Another copy, opened and rotated here.
      const rot = await caught(() => rotate({root: path.join(root, 'copied'), copiedFrom: 'ntfs'}));
      const o = rot.ok, rotError = rot.error ?? o?.error;
      seen[disk] = {made, ver, rot, o, rotError, disp, want};
    } finally { fs.rmSync(root, {recursive: true, force: true, maxRetries: 10, retryDelay: 200}); }
  }
  // Every disk's outcome first (one run shows them all), then each against its pin.
  console.log('f24 test 30 outcomes ' + JSON.stringify(Object.fromEntries(Object.entries(seen).map(([k, s]) => [k, {made: s.made.error ?? 'made', verify: s.ver.error ?? {ok: s.ver.ok.ok, failures: s.ver.ok.failures}, rotate: s.rotError ?? 'published', disposition: s.disp.error ?? {seq: s.disp.ok}, copied: s.o?.copied}]))));
  assert.deepEqual(Object.keys(seen), ['FAT32', 'exFAT', 'SMB'], 'all three disks ran');
  for (const [disk, {made, ver, o, rotError, disp, want}] of Object.entries(seen)) {
    if (want.made === 'made') assert.equal(made.error, undefined, disk + ' (1) made there: ' + JSON.stringify(made.error));
    else noLinks(made.error, disk + ' (1) made there');
    assert.equal(ver.error, undefined, disk + ' (2) verify of the copy: ' + JSON.stringify(ver.error));
    assert.equal(ver.ok.ok, true, disk + ' (2) the copy verifies: ' + JSON.stringify(ver.ok.failures));
    if (want.rotate === 'NO_HARD_LINKS') noLinks(rotError, disk + ' (3) rotated');
    else { blocked(rotError, want.rotate, 'preparation', disk + ' (3) rotated: refused at preparation'); plain(rotError, disk + ' (3)'); assert.equal(o.statements, 0, disk + ': 0 rotation statements'); assert.equal(o.record, undefined, disk + ': no record'); unchanged(o); }
    if (want.disposition === 'made') assert.equal(disp.ok, 1, disk + ' (4) the override is recorded there: ' + JSON.stringify(disp.error));
    else noLinks(disp.error, disk + ' (4) disposition log');
  }
});

test('f24 test 31: the trial proves the exact call (Delete denied on the folder children)', winOnly, async () => {
  // Why the helper's check runs directly here (MR-225 item 6): with Delete denied on the folder's children (the folder's
  // Delete-child and the files' own Delete, since Windows grants Delete through either), the store's own writer lock and side
  // files fail first (HISTORY_CONFLICT) before a rotation could reach the trial. So the test runs the helper's check in such a
  // folder and expects class 26 (access), Windows error 5, from the trial.
  const o = await sc.helperCheckDenied();
  // MR-351 row 15: the denial is verified before its outcome is read: both icacls calls succeeded, and a file made in the folder
  // after it (as the trial's are) cannot be deleted by this account.
  const denied = (s, what) => {
    assert.deepEqual(s?.icacls, [0, 0], what + ': setup: both icacls calls succeeded: ' + JSON.stringify(s));
    assert.ok(['EPERM', 'EACCES'].includes(s.fresh ?? s.rename), what + ': setup: the denial is in force for this account (' + s.me + '): ' + JSON.stringify(s));
  };
  denied(o.setup, 'test 31');
  assert.equal(o.status, 2600005, 'class 26 with Windows error 5 from the trial; the check runs directly because the store\'s writer lock fails first when Delete is denied on the folder\'s children: ' + JSON.stringify(o));
  assert.equal(o.trialFiles, 0, 'no trial file left');
  const m = work({}, 'no-trial', 'helperCheckDenied');
  denied(m.setup, 'no-trial');
  assert.equal(m.status, 0, 'no-trial: the check passes there (the publication would then be refused)');
});

test('f24 test 31 (MR-337, publish mode): Delete denied on the history: the guard\'s open is refused as access, class 26 with error 5', winOnly, async () => {
  const o = await sc.helperPublishDenied();
  // MR-351 row 15: the denial is verified before its outcome is read: both icacls calls succeeded, and this account can no longer
  // rename the history away (it needs Delete on the history or Delete-child on its folder; both are denied).
  const denied = (s, what) => {
    assert.deepEqual(s?.icacls, [0, 0], what + ': setup: both icacls calls succeeded: ' + JSON.stringify(s));
    assert.ok(['EPERM', 'EACCES'].includes(s.rename), what + ': setup: the history cannot be renamed by this account (' + s.me + '): ' + JSON.stringify(s));
  };
  denied(o.setup, 'publish mode');
  assert.equal(o.status, 2600005, 'class 26 with Windows error 5 from the guard\'s open of the history: ' + JSON.stringify(o));
  assert.equal(o.history, 'original\n', 'the history is unchanged');
  assert.equal(o.armedThere, true, 'the armed copy is still at its name');
  const m = work({}, 'openrel-5-is-25', 'helperPublishDenied');
  denied(m.setup, 'openrel-5-is-25');
  assert.equal(m.history, 'original\n', 'openrel-5-is-25: the history is unchanged');
  assert.equal(m.status, 2500005, 'openrel-5-is-25: the denial is read as a changed history (class 25)');
});

test('f24 test 32: a read-only history', winOnly, async () => {
  const o = await rotate({readOnly: true});
  blocked(o.error, 'EACCES', 'preparation');
  assert.match(o.error.message, /marked read-only/);
  assert.equal(o.statements, 0);
  const m = work({readOnly: true}, 'no-attribute-check');
  assert.equal(m.statements, 1, 'no-attribute-check: 1 statement');
});

test('f24 test 33: the history file has its own access list', winOnly, async () => {
  const o = await rotate({explicitAce: true});
  blocked(o.error, 'ACL_DIFFERS', 'preparation');
  assert.equal(o.statements, 0);
  assert.ok(o.listing.every((f) => !f.includes('.rotation.pending.json.publish-')), 'no copy left');
  const m = work({explicitAce: true}, 'no-acl-check');
  assert.equal(m.error, undefined, 'no-acl-check: published');
  assert.equal(m.explicitAceKept, false, 'no-acl-check: the entry is gone from the history');
});

test('f24 test 34: route (b): a later owner write completes the pending rotation', winOnly, async () => {
  const o = work({killAt: 'rotation-publication-verified'}, undefined, 'killed');
  assert.ok(o.resumed.ok, JSON.stringify(o.resumed));
  assert.equal(o.resumed.history.ino, o.sealed.inode, 'published by the next owner process');
  assert.equal(o.resumed.fence, false);
  const m = work({killAt: 'rotation-publication-verified'}, 'plain-rename', 'killed');
  assert.ok(!m.resumed.ok, 'base (plain rename): the resume is refused');
  assert.equal(m.resumed.history.ino, m.base.ino, 'base: the history unchanged');
});

test('f24 test 35: route (c): the SDK custody reopen', winOnly, () => {
  // "repair resumes the withheld private rotation after interruption and leaves public authority fenced" (in test 28's set)
  // publishes through withRotationRepairCustody's reopen(); run here alone, then under no-restore.
  const dir = fileURLToPath(new URL('.', import.meta.url));
  const run = (mutant) => spawnSyncBounded(process.execPath, ['--conditions=irontrellis-test', '--test-reporter=spec', '--import', pathToFileURL(path.join(dir, 'support', 'f24-mutant-hook.mjs')).href, '--test', '--test-name-pattern=repair resumes the withheld private rotation', path.join(dir, 'two-phase-rotation.test.mjs')],
    {encoding: 'utf8', timeout: 1800000, cwd: path.join(dir, '..'), env: {...childEnv(), IRONTRELLIS_TEST_WINDOWS_HELPER_APPROVED: '1', ...(mutant ? {IT_F24_MUTANT: mutant} : {})}});
  assert.match(run().stdout, /ℹ fail 0/);
  assert.doesNotMatch(run('no-restore').stdout, /ℹ fail 0/, 'no-restore: the reopen is refused (ROTATION_FILE_CHANGED) and the fence stays');
});

test('f24 test 36: irontrellis doctor runs the check', async () => {
  const pass = await sc.EXTRA_DOCTOR({...INJ, standIn: {approval: 'valid', check: [0]}});
  assert.ok(pass.some((f) => f.code === 'WINDOWS_ROTATION_CHECK' && f.level === 'OK'), JSON.stringify(pass));
  const fail = await sc.EXTRA_DOCTOR({...INJ, standIn: {approval: 'valid', check: [{status: null, error: 'ENOENT'}]}});
  assert.ok(fail.some((f) => f.code === 'WINDOWS_ROTATION_CHECK' && f.level === 'FAIL' && f.fix.includes('powershell.exe')), JSON.stringify(fail));
  const m = work({...INJ, standIn: {approval: 'valid', check: [{status: null, error: 'ENOENT'}]}}, 'doctor-no-check', 'doctor');
  assert.ok(!m.findings.some((f) => f.level === 'FAIL'), 'doctor-no-check: a pass is reported with PowerShell missing');
  if (WIN) {
    const real = await sc.EXTRA_DOCTOR({approved: true});
    assert.ok(real.some((f) => f.code === 'WINDOWS_ROTATION_CHECK' && f.level === 'OK'), 'Windows: the real check passes: ' + JSON.stringify(real));
  }
});

test('f24 test 37: the flush after the replace', async () => {
  const o = await rotate({...INJ, preset: 'fsyncSpy'});
  published(o);
  const firstOpen = o.spyCalls.findIndex((c) => c.kind === 'open');
  const flush = o.spyCalls.findIndex((c) => c.kind === 'fsync' && c.ino === o.sealed.inode);
  assert.ok(flush >= 0 && (firstOpen < 0 || flush < firstOpen), 'fsyncSync on the descriptor whose file is the history, before check 4 opens it: ' + JSON.stringify(o.spyCalls.slice(0, 6)));
  const m = work({...INJ, preset: 'fsyncSpy'}, 'no-flush');
  assert.ok(!m.spyCalls.some((c) => c.kind === 'fsync' && c.ino === m.sealed.inode && m.spyCalls.indexOf(c) < Math.max(0, m.spyCalls.findIndex((x) => x.kind === 'open'))), 'no-flush: no such call');
});

test('f24 test 38: a Node that is not x64', async () => {
  for (const arch of ['ia32', 'arm64']) {
    const o = await rotate({...INJ, arch});
    blocked(o.error, 'ENOSYS', 'preparation');
    assert.equal(o.error.architecture, arch);
    assert.ok(o.error.message.includes('this Node is ' + arch + '.'), o.error.message);
    assert.deepEqual(o.children, {});
  }
  published(await rotate({...INJ, arch: 'x64'}));
  const m = work({...INJ, arch: 'ia32'}, 'no-arch-test');
  assert.ok((m.children.approval ?? 0) >= 1, 'no-arch-test: a child');
  const n = work({...INJ, arch: 'arm64'}, 'ia32-only');
  assert.ok((n.children.approval ?? 0) >= 1, 'ia32-only: an arm64 run starts a child');
});

test('f24 test 39: a disk that refuses at publication', async () => {
  const o = await rotate({...INJ, standIn: {publish: [2300000]}, then: 'write-and-rerun', rerunStandIn: {check: [2300000]}});
  blocked(o.error, 'ENOTSUP', 'publication');
  notReplaced(o);
  assert.equal(o.write.reason, 'ROTATION_PENDING');
  blocked(o.rerun, 'ENOTSUP', 'publication', 'rerun with the cause persisting');
  assert.equal(o.after.armed !== undefined, true);
  const ok = await rotate({...INJ, standIn: {publish: [2300000]}, then: 'rerun', rerunStandIn: {}});
  assert.ok(ok.rerun.ok && ok.rerun.sameArmedCopy, 'rerun with the stand-ins succeeding: published from the same armed copy');
  const f = work({...INJ, standIn: {publish: [2300000]}}, 'fence-on-enotsup');
  assert.equal(f.fence, true, 'fence-on-enotsup: a fence file appears');
  const r = work({...INJ, standIn: {publish: [2300000]}, then: 'rerun', rerunStandIn: {check: [2300000]}, countRerun: true}, 'no-second-check');
  assert.ok(r.rerunChildren.publish >= 1, 'no-recheck: a publish child is started on the rerun');
});

// ---------------------------------------------------------------- tests 40 to 70: the approval (section 3A) and the record store (3B)
const prompting = {...INJ, promptPath: true, tty: true};
const noApproval = {approval: 'none'};

test('f24 test 40: no interactive session, no approval', async () => {
  const o = await rotate({...INJ, standIn: noApproval});
  blocked(o.error, 'HELPER_NOT_APPROVED', 'preparation');
  assert.match(o.error.message, /irontrellis windows approve-helper|approved that helper/);
  assert.equal((o.children.check ?? 0) + (o.children.publish ?? 0), 0, '0 check or publish children');
  assert.equal(o.statements, 0);
  unchanged(o);
  assert.deepEqual(o.recordKinds, ['refused-no-session']);
  // Injected: a request that ends with error 1459 gives the same token.
  const r = await rotate({...prompting, standIn: {approval: 'none', request: [2901459]}, answers: ['2']});
  blocked(r.error, 'HELPER_NOT_APPROVED', 'preparation', '1459');
  if (WIN) {
    const real = await rotate({approved: false});
    blocked(real.error, 'HELPER_NOT_APPROVED', 'preparation', 'Windows, an ssh session as itrunner');
    assert.equal(real.statements, 0);
    assert.deepEqual(real.recordKinds, ['refused-no-session']);
  }
  const g = work({...INJ, standIn: noApproval}, 'gate-after-check');
  assert.ok(g.children.check >= 1, 'gate-after-check: a check child starts');
  const s = work({...INJ, standIn: noApproval}, 'silent-run');
  assert.equal(s.error, undefined, 'silent-run: the rotation publishes: ' + JSON.stringify(s.error));
  const u = work({...prompting, standIn: {approval: 'none', request: [2901459]}, answers: ['2']}, '1459-is-unavailable');
  blocked(u.error, 'HELPER_APPROVAL_UNAVAILABLE', 'preparation', '1459-is-unavailable');
});

test('f24 test 41: no interactive session, an enduring approval present (injected; the real one needs the elevated job)', async () => {
  const o = await rotate({...INJ, promptPath: true, tty: false, answers: ['1']});
  published(o);
  assert.equal(o.prompts, undefined, '0 prompts');
  assert.equal(o.children.request, undefined, '0 requests');
  const covered = o.records.find((r) => r.kind === 'covered'), used = o.records.find((r) => r.kind === 'used');
  assert.ok(covered && used && covered.body.approvalId === 'a'.repeat(32) && used.body.approvalId === covered.body.approvalId, 'a covered and a used line naming the approval id');
  assert.equal(covered.body.eventId, used.body.eventId);
  const m = work({...INJ, promptPath: true, tty: false, answers: ['1'], standIn: {grantOnRequest: 'always'}}, 'prompt-without-session');
  assert.ok((m.children.request ?? 0) >= 1, 'prompt-without-session: a request is started');
});

test('f24 MR-339: the rotation that creates the record file writes covered and used (the identity of the creating handle)', winOnly, async () => {
  const o = await rotate({...INJ, promptPath: true, tty: false, answers: ['1']});
  published(o);
  assert.equal(o.children['record-create'], 1, 'the record file was created in this rotation: ' + JSON.stringify(o.children));
  const kinds = o.records.map((r) => r.kind);
  assert.ok(kinds.includes('covered') && kinds.includes('used'), 'covered and used are both written: ' + JSON.stringify(kinds));
  assert.equal(o.recordRefused, undefined, 'no line was refused: ' + JSON.stringify(o.recordRefused));
  // Contrast: only the approval read's facts (taken before the file existed): the publication's used line is lost.
  const m = work({...INJ, promptPath: true, tty: false, answers: ['1']}, 'created-identity-forgotten');
  assert.ok(m.recordRefused?.some((r) => r.kind === 'used' && r.reason === 'IDENTITY_UNPROVEN'), 'created-identity-forgotten: used refused, IDENTITY_UNPROVEN: ' + JSON.stringify(m.recordRefused));
});

test('f24 MR-339: a record file swapped between preparation and publication is refused, never adopted by its name', winOnly, async () => {
  let swapped;
  const o = await rotate({...INJ, promptPath: true, tty: false, answers: ['1'], cut: (name, {out}) => {
    if (name !== 'rotation-publication-armed' || swapped !== undefined) return;
    const file = path.join(out.recordsDir, fs.readdirSync(out.recordsDir).find((n) => n.endsWith('.jsonl')));
    const bytes = fs.readFileSync(file);
    fs.renameSync(file, file + '.aside'); fs.writeFileSync(file, bytes); // the same name and bytes, another file
    swapped = {file, bytes: bytes.toString('utf8')};
  }});
  published(o);
  assert.ok(swapped !== undefined, 'the record file was swapped after preparation');
  assert.ok(o.recordRefused?.some((r) => r.kind === 'used' && r.reason === 'NOT_OWN_FILE'), 'used refused: the file at the name is not the one this process created: ' + JSON.stringify(o.recordRefused));
  assert.equal(fs.readFileSync(swapped.file, 'utf8'), swapped.bytes, 'nothing was appended to the swapped-in file');
});

test('f24 test 42: the prompt, approve once (injected; the real prompt is test 57)', async () => {
  const o = await rotate({...prompting, standIn: {approval: 'none', grantOnRequest: true}, answers: ['1'], rotations: 2});
  assert.ok(o.each[0].ok, JSON.stringify(o.each[0]));
  const text = wr.promptText(o.historyFile, 'F24HOST\\op', 'F24HOST', wr.auditLine({records: []}));
  assert.equal(o.prompts[0], text, 'text 1, byte for byte');
  assert.match(text, /  1  Approve this once[\s\S]*  2  Approve always[\s\S]*  3  Do not approve/);
  assert.equal(o.each[0].children.request, 1, 'one request');
  assert.equal(o.records.find((r) => r.kind === 'approved-once') !== undefined, true);
  assert.equal(o.prompts.length, 2, 'a second rotation of the same history asks again');
  const m = work({...prompting, standIn: {approval: 'none', grantOnRequest: true}, answers: ['1'], rotations: 2}, 'once-is-always');
  assert.equal(m.prompts.length, 1, 'once-is-always: the second rotation does not ask');
});

test('f24 test 43: approve always', async () => {
  const o = await rotate({...prompting, standIn: {approval: 'none', grantOnRequest: true}, answers: ['2'], rotations: 3});
  assert.ok(o.each.every((e) => e.ok), JSON.stringify(o.each));
  assert.equal(o.prompts.length, 1, 'the second and third rotations do not ask');
  const m = work({...prompting, standIn: {approval: 'none', grantOnRequest: true}, answers: ['2'], rotations: 2}, 'always-is-once');
  assert.equal(m.prompts.length, 2, 'always-is-once: the second asks');
});

test('f24 test 44: refuse at IronTrellis\'s prompt', async () => {
  const o = await rotate({...prompting, standIn: noApproval, answers: ['3']});
  blocked(o.error, 'HELPER_REFUSED', 'preparation');
  assert.equal(o.children.request, undefined, '0 requests');
  assert.equal((o.children.check ?? 0) + (o.children.publish ?? 0), 0);
  assert.equal(o.statements, 0);
  unchanged(o);
  assert.ok(!o.listing.some((f) => /record|jsonl$/.test(f) && f !== 'history.jsonl'), 'no file is written beside the history: ' + o.listing);
  const line = o.records.find((r) => r.kind === 'refused');
  assert.ok(line, 'one refused line');
  // MR-235 item 3 (MR-211 item 9): the account keys are {id, name}; f24's writer wrote "sid" until this flip.
  assert.equal(line.account.id, SID); assert.equal(line.account.sid, undefined);
  assert.ok(line.at && line.zone.offset === '-08:00' && line.zone.name === 'Pacific Standard Time' && line.body.session !== undefined);
  const n = work({...prompting, standIn: noApproval, answers: ['3']}, 'refusal-not-recorded');
  assert.equal(n.records.filter((r) => r.kind === 'refused').length, 0, 'refusal-not-recorded: no line');
  const b = work({...prompting, standIn: noApproval, answers: ['3']}, 'record-beside-history');
  assert.ok(b.listing.some((f) => f.endsWith('.jsonl') && f !== 'history.jsonl'), 'record-beside-history: a file appears in the history folder');
});

test('f24 test 45: the handover: one account\'s refusal is shown to the next (injected second account)', async () => {
  const o = await rotate({...INJ, preset: 'handover'});
  blocked(o.error, 'HELPER_NOT_APPROVED', 'preparation');
  const want = 'The Windows publication helper was refused by itrunner (F24HOST\\itrunner) at 2026-11-29 18:50:11 -08:00 (Pacific Standard Time).';
  assert.ok(o.error.message.startsWith(want), o.error.message);
  const a = work({...INJ, preset: 'handover'}, 'own-file-only');
  assert.ok(!a.error.message.includes('was refused by'), 'own-file-only: no sentence');
  const u = work({...INJ, preset: 'handover'}, 'utc-only');
  assert.ok(!u.error.message.includes('Pacific Standard Time'), 'utc-only: the line lacks the zone');
  const f = await rotate({...INJ, preset: 'handover', lineNames: 'other'});
  assert.ok(f.error.message.includes('refused by itrunner (F24HOST\\itrunner)') && f.error.message.includes('This line is in a file written by itrunner, not by itother.'), f.error.message);
  const m = work({...INJ, preset: 'handover', lineNames: 'other'}, 'account-from-line');
  assert.ok(m.error.message.includes('refused by itother'), 'account-from-line: the line attributed to itother: ' + m.error.message);
});
test('f24 test 45 (a, b): the second account reads the first account\'s file and cannot change it', {skip: process.env.IRONTRELLIS_TEST_F24_SECOND_ACCOUNT_RECEIPT ? false : 'runs from the second account\'s own ssh session with PowerShell: the f24 founder package r3l, Builder part, at the final head (verdict "test 66 A5 / test 45 (a),(b)"; skips-01 PLAN.md F-ELEV), and here when IRONTRELLIS_TEST_F24_SECOND_ACCOUNT_RECEIPT names its receipt f24-t45-itother.txt'}, () => {
  const receipt = fs.readFileSync(process.env.IRONTRELLIS_TEST_F24_SECOND_ACCOUNT_RECEIPT, 'utf8');
  assert.match(receipt, /READ-SAME-BYTES/);
  assert.match(receipt, /APPEND-REFUSED/);
  assert.match(receipt, /DELETE-REFUSED/);
});
test('f24 test 45 (c): the handover with the real second account', founder('item 9 (read and execute on Node for itother)'), () => {});

const ACCOUNT_NAME = 'F24HOST\\op';
const onRecordExtra = (token) => token === 'HELPER_REFUSED' ? {refusedBy: {operator: 'op', account: 'H\\op', at: 't'}} : token === 'HELPER_PROMPT_DECLINED' ? {promptDeclined: {account: 'H\\op', at: 't'}} : {};
test('f24 test 46: cancel at Windows\' prompt (injected; real in test 57)', async () => {
  // MR-272: ERROR_CANCELLED (1223) is a No or a prompt Windows closed unanswered: the code, the record and every text say both,
  // name whose prompt it was, and never say that anyone refused.
  const o = await rotate({...prompting, standIn: {approval: 'none', request: [2901223]}, answers: ['2']});
  blocked(o.error, 'HELPER_PROMPT_DECLINED', 'preparation');
  assert.ok(o.recordKinds.includes('declined-or-unanswered-at-windows-prompt'), o.recordKinds);
  assert.ok(!o.recordKinds.includes('refused') && !o.recordKinds.includes('refused-at-windows-prompt'), 'no refusal kind: ' + o.recordKinds);
  assert.ok(o.error.message.includes('the Windows approval prompt for ' + ACCOUNT_NAME + ' was declined or closed unanswered at '), o.error.message);
  assert.ok(o.error.message.includes('Windows closes an unanswered prompt as a refusal, so IronTrellis cannot tell which.'), o.error.message);
  assert.ok(!/refused by/i.test(o.error.message), 'no "refused by": ' + o.error.message);
  assert.equal(o.error.refusedBy, undefined, 'the detail has no refusedBy');
  assert.equal(o.error.promptDeclined?.account, ACCOUNT_NAME, 'the detail names whose prompt it was');
  // The next run (A10): the record on file is said as declined or unanswered, never as "refused by".
  const n = await rotate({...prompting, standIn: {approval: 'none', request: [2901223]}, answers: ['2', '3'], rotations: 2});
  const said = (n.prompts ?? []).join('');
  assert.ok(said.includes('The Windows approval prompt for ') && said.includes(' was declined or closed unanswered at ') && said.includes('(Windows closes an unanswered prompt as a refusal)'), said.slice(0, 400));
  assert.ok(!said.includes('was refused by'), 'the next run does not say "refused by"');
  const m = work({...prompting, standIn: {approval: 'none', request: [2901223]}, answers: ['2']}, 'cancel-is-error');
  blocked(m.error, 'HELPER_APPROVAL_UNAVAILABLE', 'preparation', 'cancel-is-error');
  assert.ok(!m.recordKinds.includes('declined-or-unanswered-at-windows-prompt'), 'cancel-is-error: no declined line');
});

test('MR-384/388: Windows not answering within the helper\'s own limit is the 1223 outcome, the request abandoned; our backstop is "unavailable"; lines name their prompt', async () => {
  // The product's own limits, scaled together by the seam (1/24: 5 s and 5.4 s). On Windows the REAL helper text runs, its request
  // call replaced by a long wait, so the helper's own limit ends it (class 29, 1460) after removing the argument file.
  const o = await rotate({...prompting, requestLimitScale: 1 / 24, standIn: {approval: 'none', request: [{pending: true}]}, answers: ['2']});
  blocked(o.error, 'HELPER_PROMPT_DECLINED', 'preparation', 'pending');
  assert.deepEqual(o.requests.map((r) => [r.limit, r.backstop]), [['5000', 15000]], 'pending: the scaled limit and the unscaled 10 s margin reach the child');
  assert.equal(o.requests[0].argAfterChild, false, 'pending: the HELPER itself removed the argument file (before the parent could)');
  assert.equal(fs.existsSync(o.requests[0].argFile), false, 'pending: the argument file is gone');
  const pend = o.records.find((r) => r.kind === 'declined-or-unanswered-at-windows-prompt');
  assert.ok(pend !== undefined && !o.recordKinds.includes('unanswered') && !o.recordKinds.includes('unavailable'), 'pending: one decline line: ' + o.recordKinds);
  assert.equal(pend.body.method, 'Windows prompt'); assert.equal(pend.body.abandoned, true); assert.match(pend.body.requestId, /^[0-9a-f]{32}$/);
  assert.ok(o.error.message.includes('was declined or closed unanswered at ') && o.error.message.includes('Windows closes an unanswered prompt as a refusal, so IronTrellis cannot tell which.'), 'pending: the 1223 text: ' + o.error.message);
  // Unscaled, the product gives the child its constants: 120 s of its own, 130 s backstop (the margin is the helper's start-up).
  const c = await rotate({...prompting, standIn: {approval: 'none', request: [2901223]}, answers: ['2']});
  assert.deepEqual(c.requests.map((r) => [r.limit, r.backstop]), [[String(platform.WINDOWS_PROMPT_REQUEST_LIMIT_MS), platform.WINDOWS_REQUEST_TIMEOUT_MS]]);
  assert.deepEqual([platform.WINDOWS_PROMPT_REQUEST_LIMIT_MS, platform.WINDOWS_REQUEST_TIMEOUT_MS], [120000, 130000], 'the limits');
  const dec = c.records.find((r) => r.kind === 'declined-or-unanswered-at-windows-prompt');
  assert.equal(dec.body.method, 'Windows prompt'); assert.equal(dec.body.abandoned, undefined, 'a real 1223 is not an abandoned request');
  // Our backstop's kill (a signal, or a timeout error with none): "unavailable", never a decline; the request is abandoned too.
  for (const end of [{signal: 'SIGTERM'}, {signal: null, error: 'ETIMEDOUT'}]) {
    const b = await rotate({...prompting, standIn: {approval: 'none', request: [end]}, answers: ['2']});
    blocked(b.error, 'HELPER_APPROVAL_UNAVAILABLE', 'preparation', JSON.stringify(end));
    const u = b.records.find((r) => r.kind === 'unavailable');
    assert.ok(u !== undefined && !b.recordKinds.includes('declined-or-unanswered-at-windows-prompt'), JSON.stringify(end) + ': ' + b.recordKinds);
    assert.equal(u.body.method, 'Windows prompt'); assert.equal(u.body.abandoned, true);
    assert.equal(fs.existsSync(b.requests[0].argFile), false, JSON.stringify(end) + ': the argument file is gone');
  }
  // IronTrellis's own menu with no answer: "unanswered", naming IronTrellis's prompt; the two bodies differ.
  const m = await rotate({...prompting, standIn: noApproval, answers: ['EOF']});
  const menuLine = m.records.find((r) => r.kind === 'unanswered');
  assert.equal(menuLine.body.method, 'IronTrellis prompt');
  assert.notEqual(menuLine.body.method, dec.body.method, 'the two bodies differ');
  // A request whose argument file cannot be written (its TEMP made read-only after the approval read; POSIX modes, so not on
  // Windows): no request is started, "unavailable" with the reason.
  if (process.platform !== 'win32') {
    let temp;
    const nf = await rotate({...prompting, standIn: {approval: 'none'}, answers: ['2'], before: ({root}) => { temp = path.join(root, '.temp'); },
      // the account's own file exists already, so its line needs no record-create child (that child would use the read-only TEMP too)
      recordLines: [{file: SID + '.jsonl', kind: 'refusal', at: new Date().toISOString(), account: {id: SID, name: ACCOUNT_NAME}, body: {}}],
      onChild: (mode) => { if (mode === 'approval' && temp !== undefined) fs.chmodSync(temp, 0o500); }});
    if (temp !== undefined) fs.chmodSync(temp, 0o700);
    blocked(nf.error, 'HELPER_APPROVAL_UNAVAILABLE', 'preparation', 'argument file');
    assert.equal(nf.children.request, undefined, 'no request started');
    assert.equal(nf.records.find((r) => r.kind === 'unavailable')?.body.notStarted, 'argument-file');
  }
});

test('MR-388: a late Yes after the request was abandoned never gives an approval a rotation accepts (step check and reader check, each alone)', async () => {
  // First rotation: our backstop ends the request while Windows still waits; the elevated step of a late Yes then runs (stand-in, at
  // the store re-read) and can act only while the argument file is there. Second rotation: the store must not give an approval.
  // A fresh scenario for every run (a run consumes its answers and statuses).
  const late = () => ({...prompting, standIn: {approval: 'none', request: [{late: true}, 2901223]}, answers: ['2', '3'], rotations: 2});
  const o = await rotate(late());
  blocked(o.each[0].error, 'HELPER_APPROVAL_UNAVAILABLE', 'preparation', 'first rotation');
  blocked(o.each[1].error, 'HELPER_REFUSED', 'preparation', 'second rotation: no approval accepted, the menu again');
  // Each check alone stops it: without the argument file's removal the late step writes, and the reader refuses it (no asking
  // rotation accepted it: MR-396 positive binding); without the reader's rule the late step finds no file and writes nothing.
  for (const mutant of ['no-arg-removal', 'no-abandon-check']) {
    const w = work(late(), mutant);
    blocked(w.each[1].error, 'HELPER_REFUSED', 'preparation', mutant + ': still refused by the other check');
    // and the check that stopped it is the other one: the argument file was left (no-arg-removal) or removed (no-abandon-check).
    assert.equal(w.requests[0].argLeft, mutant === 'no-arg-removal', mutant + ': argument file left = ' + w.requests[0].argLeft);
  }
  // With both checks removed the late approval is accepted: the second rotation runs without a prompt (the behaviour, not a text).
  const both = work(late(), 'no-arg-removal-no-abandon-check');
  assert.equal(both.each[1].error, undefined, 'both removed: the late approval is accepted');
  assert.ok(both.recordKinds.includes('used') && (both.children.publish ?? 0) >= 1, 'both removed: the second rotation used the late approval: ' + both.recordKinds);
  // In the product as it is, the first rotation removed the argument file, so the late step wrote nothing.
  assert.equal(o.requests[0].argLeft, false, 'the argument file is removed when the request is abandoned');
});

test('MR-388 (Astra H1/H3): a grant at the boundary of an abandoned request, or a concurrent approval, never becomes this prompt\'s success', async () => {
  // H1: the step of a Yes at the boundary wrote its grant before the re-read; the helper still ended with its own limit (1460).
  const b = () => ({...prompting, standIn: {approval: 'none', request: [{boundary: true}, 2901223]}, answers: ['2', '3'], rotations: 2});
  const o = await rotate(b());
  blocked(o.each[0].error, 'HELPER_PROMPT_DECLINED', 'preparation', 'boundary: the abandoned request is refused');
  assert.ok(!o.recordKinds.includes('approved-always') && !o.recordKinds.includes('used'), 'boundary: no success line, nothing used: ' + o.recordKinds);
  const ab = o.records.find((r) => r.kind === 'declined-or-unanswered-at-windows-prompt' && r.body.abandoned === true);
  assert.ok(ab !== undefined, 'boundary: the abandon line is written');
  blocked(o.each[1].error, 'HELPER_REFUSED', 'preparation', 'boundary: the next rotation does not take the grant either (the menu again)');
  // The mutant that lets the boundary grant through (no abandon-first branch, any fresh grant is success): the rotation proceeds.
  const mb = work(b(), 'boundary-grant-accepted');
  assert.equal(mb.each[0].error, undefined, 'mutant boundary-grant-accepted: the abandoned request\'s grant authorizes the rotation');
  // H3: Windows declined this request while another approval appeared: not this prompt's success, and declined as Windows said.
  for (const other of ['f'.repeat(32), 'none']) {
    const c = await rotate({...prompting, standIn: {approval: 'none', request: [{concurrent: other}]}, answers: ['1']});
    blocked(c.error, 'HELPER_PROMPT_DECLINED', 'preparation', 'concurrent ' + other);
    assert.ok(!c.recordKinds.includes('approved-once') && !c.recordKinds.includes('approved-always'), 'concurrent ' + other + ': no success line for this prompt: ' + c.recordKinds);
  }
  const mc = work({...prompting, standIn: {approval: 'none', request: [{concurrent: 'none'}]}, answers: ['1']}, 'any-fresh-grant-is-success');
  assert.ok(mc.error === undefined && mc.recordKinds.includes('approved-once'), 'mutant any-fresh-grant-is-success: the concurrent approval is taken as this prompt\'s success: ' + mc.recordKinds);
  // The ordinary success: this request's own grant (its request id) is the success, and the line carries that id.
  const s = await rotate({...prompting, standIn: {approval: 'none', grantOnRequest: true}, answers: ['2']});
  assert.equal(s.error, undefined, 'own grant: the rotation proceeds');
  const ok = s.records.find((r) => r.kind === 'approved-always');
  assert.ok(ok !== undefined && /^[0-9a-f]{32}$/.test(ok.body.requestId) && ok.body.prompt === 'Windows prompt', 'own grant: the success line names this request: ' + JSON.stringify(ok?.body));
});

test('MR-396 (positive binding): a request-bound approval counts only with its asking rotation\'s approved line in the account\'s own readable file', async () => {
  const approvedLine = (id) => ({file: SID + '.jsonl', kind: 'approved-always', at: new Date().toISOString(), account: {id: SID, name: ACCOUNT_NAME}, body: {approvalId: 'b'.repeat(32), method: 'consent', prompt: 'Windows prompt', requestId: id}});
  const bound = (id) => ({approval: {records: [{request: id}]}});
  // HIGH (2): an approval whose request no rotation accepted (no line at all: the window before the asking rotation writes it,
  // or a request that ended without acceptance) is never used: the rotation is refused, nothing published.
  const none = await rotate({...INJ, standIn: bound('c'.repeat(32))});
  blocked(none.error, 'HELPER_NOT_APPROVED', 'preparation', 'no approved line: not used');
  assert.equal((none.children.publish ?? 0), 0, 'nothing published');
  // With its asking rotation's approved line: used.
  const yes = await rotate({...INJ, standIn: bound('c'.repeat(32)), recordLines: [approvedLine('c'.repeat(32))]});
  assert.equal(yes.error, undefined, 'its approved line: used');
  // Another request's approved line, or an abandon line, never stands in for it.
  const other = await rotate({...INJ, standIn: bound('c'.repeat(32)), recordLines: [approvedLine('d'.repeat(32))]});
  blocked(other.error, 'HELPER_NOT_APPROVED', 'preparation', 'another request\'s line: not used');
  // The own file unreadable (a directory): fail closed; a malformed line (no body) is skipped, the real line still counts.
  const dir = await rotate({...INJ, standIn: bound('c'.repeat(32)), ownFileAsDirectory: true});
  blocked(dir.error, 'HELPER_NOT_APPROVED', 'preparation', 'own file unreadable: not used');
  const odd = await rotate({...INJ, standIn: bound('c'.repeat(32)), recordLines: [{file: SID + '.jsonl', kind: 'approved-always', at: new Date().toISOString(), body: null}, approvedLine('c'.repeat(32))]});
  assert.equal(odd.error, undefined, 'a malformed line does not hide the real approved line');
  // Mutant: the rule removed: the unaccepted approval is used (HIGH (2) red on the behaviour).
  const m = work({...INJ, standIn: bound('c'.repeat(32))}, 'accept-unaccepted-request-grant');
  assert.equal(m.error, undefined, 'mutant accept-unaccepted-request-grant: the unaccepted approval is used');
  assert.ok((m.children.publish ?? 0) >= 1, 'mutant: and the rotation published');
});

test('MR-396: HIGH (1): a late grant after an abandon line that could not be written is never used', async () => {
  // The records folder is missing, so the abandon line cannot be written; a step already past its checks then writes its grant.
  const h1 = () => ({...prompting, noRecordsFolder: true, standIn: {approval: 'none', request: [{late: true, pastChecks: true}, 2901223]}, answers: ['2', '3'], rotations: 2});
  const a = await rotate(h1());
  blocked(a.each[0].error, 'HELPER_APPROVAL_UNAVAILABLE', 'preparation', 'h1: first rotation');
  assert.equal(a.each[0].error.recordNotWritten, true, 'h1: the abandon line was not written');
  blocked(a.each[1].error, 'HELPER_REFUSED', 'preparation', 'h1: the late grant is not used (the menu again)');
  const m = work(h1(), 'accept-unaccepted-request-grant');
  assert.equal(m.each[1].error, undefined, 'mutant accept-unaccepted-request-grant (h1): the late grant is used');
});

test('MR-396: a numeric request exit leaves no late grant usable', async () => {
  // The request child exits with a status of its own (not 1460, no signal), and its step, already past its checks, writes the
  // grant only after this rotation's re-read (skipReads 1). (A grant already there at the re-read is the asking rotation's own
  // success: it accepts it and writes its approved line, as for any answered request.)
  const nx = () => ({...prompting, standIn: {approval: 'none', request: [{late: true, pastChecks: true, skipReads: 1, status: 2400005}, 2901223]}, answers: ['2', '3'], rotations: 2});
  const b = await rotate(nx());
  blocked(b.each[0].error, 'HELPER_APPROVAL_UNAVAILABLE', 'preparation', 'numeric: first rotation');
  blocked(b.each[1].error, 'HELPER_REFUSED', 'preparation', 'numeric: the late grant is not used');
  const m = work(nx(), 'accept-unaccepted-request-grant');
  assert.equal(m.each[1].error, undefined, 'mutant accept-unaccepted-request-grant (numeric): the late grant is used');
});

test('MR-396 (Windows): the first prompt that makes the account\'s record file still takes its own grant (fresh identity facts)', {skip: process.platform === 'win32' ? false : 'the record file identity check is Windows-only (windowsFileRules)'}, async () => {
  // No own record file before: the success line creates it; the gate must then read the file's real identity, not the facts
  // gathered before it existed (7ac4c6b7 refused its own grant here).
  const s = await rotate({...prompting, standIn: {approval: 'none', grantOnRequest: true}, answers: ['2']});
  assert.equal(s.error, undefined, 'the first prompt\'s own grant is taken');
  assert.ok(s.recordKinds.includes('approved-always') && s.recordKinds.includes('used'), 'approved and used: ' + s.recordKinds);
  const m = work({...prompting, standIn: {approval: 'none', grantOnRequest: true}, answers: ['2']}, 'stale-facts-after-success');
  assert.notEqual(m.error, undefined, 'mutant stale-facts-after-success: its own grant is refused');
});

test('MR-388, shipped path (prompt path off): approve-helper approvals (no request id) are accepted exactly as before', async () => {
  const abandon = (id) => [{file: SID + '.jsonl', kind: 'declined-or-unanswered-at-windows-prompt', at: new Date().toISOString(), account: {id: SID, name: ACCOUNT_NAME}, body: {stage: 'preparation', method: 'Windows prompt', requestId: id, abandoned: true}}];
  const plain = await rotate({...INJ, standIn: {approval: {records: [{}]}}, recordLines: abandon('a'.repeat(32))});
  assert.equal(plain.error, undefined, 'an approve-helper approval is accepted with other lines present');
  const noLines = await rotate({...INJ, standIn: {approval: {records: [{}]}}});
  assert.equal(noLines.error, undefined, 'unchanged: an approval with no lines at all');
  const dirFile = await rotate({...INJ, standIn: {approval: {records: [{}]}}, ownFileAsDirectory: true});
  assert.equal(dirFile.error, undefined, 'unchanged: an unreadable own file does not touch an approve-helper approval');
});
test('rehearsal 4, MR-294: a refusal not recorded because the record folder does not exist says so in one line, on every refusal path; with the folder, nothing is said', async () => {
  const LINE = 'This refusal was not recorded: the operator-records folder does not exist yet';
  const paths = [
    ['HELPER_PROMPT_DECLINED', {...prompting, standIn: {approval: 'none', request: [2901223]}, answers: ['2']}],
    ['HELPER_REFUSED', {...prompting, standIn: {approval: 'none'}, answers: ['3']}],
    ['HELPER_APPROVAL_UNAVAILABLE', {...prompting, standIn: {approval: 'none'}, answers: ['EOF']}],
    ['HELPER_NOT_APPROVED', {...INJ, standIn: {approval: 'none'}}],
  ];
  for (const [token, opts] of paths) {
    const o = await rotate({...opts, noRecordsFolder: true});
    blocked(o.error, token, 'preparation', token);
    assert.equal(o.error.recordNotWritten, true, token);
    assert.equal(o.error.recordsFolderMissing, true, token + ': the detail says the folder is missing');
    assert.ok(!o.error.message.includes('could not be recorded in the operator-record store'), token + ': the folder line replaces the general one: ' + o.error.message);
    const cmd = 'irontrellis windows approve-helper --history ' + o.historyFile;
    if (token === 'HELPER_NOT_APPROVED') {
      // the next step already names the command: the folder line does not repeat it
      assert.ok(o.error.message.includes(LINE + '.'), token + ': ' + o.error.message);
      assert.ok(!o.error.message.includes('creates it with'), token + ': named once: ' + o.error.message);
      assert.ok(wr.rotationBlockedText(o.error.detail ?? o.error).nextStep.includes('irontrellis windows approve-helper --history'), token + ': the next step names it');
    } else {
      assert.ok(o.error.message.includes(LINE + '; an administrator creates it with: ' + cmd + '.'), token + ': the exact line: ' + o.error.message);
    }
    const w = await rotate(opts);
    blocked(w.error, token, 'preparation', token + ' with the folder');
    assert.equal(w.error.recordsFolderMissing, undefined, token + ': with the folder, no folder flag');
    assert.ok(!w.error.message.includes('was not recorded') && !w.error.message.includes('could not be recorded'), token + ': with the folder, recorded and nothing said: ' + w.error.message);
  }
});

test('f24 test 47: the approval is read from the store, not from the request\'s exit', async () => {
  const o = await rotate({...prompting, standIn: {approval: 'none', request: [0]}, answers: ['2']});
  blocked(o.error, 'HELPER_APPROVAL_UNAVAILABLE', 'preparation');
  assert.equal((o.children.check ?? 0) + (o.children.publish ?? 0), 0);
  const m = work({...prompting, standIn: {approval: 'none', request: [0]}, answers: ['2']}, 'trust-request-exit');
  assert.ok((m.children.check ?? 0) >= 1, 'trust-request-exit: the helper runs');
});

test('f24 test 48: a planted approval is ignored', async () => {
  const u = await rotate({...INJ, standIn: {approval: 'untrusted'}});
  blocked(u.error, 'HELPER_APPROVAL_UNAVAILABLE', 'preparation');
  assert.match(u.error.message, /could not be read as written by an administrator/);
  const line = await rotate({...INJ, standIn: noApproval, preset: 'plantedLine'});
  blocked(line.error, 'HELPER_NOT_APPROVED', 'preparation', 'an approved-always line in this account\'s own record file');
  const ml = work({...INJ, standIn: noApproval, preset: 'plantedLine'}, 'record-line-is-approval');
  assert.ok((ml.children.check ?? 0) >= 1, 'record-line-is-approval: the helper runs');
  if (WIN) {
    // MR-365 (finding): vacuous since MR-308. The planted value lacked the binding (vol64 + dir) every approval carries since MR-308,
    // so the reads-user-hive contrast was refused before the helper and this half proved nothing; the plant now carries it.
    const real = await rotate({approved: false, preset: 'plantedUserHive'});
    assert.equal(real.planted, 0, 'the plant was written');
    assert.match(real.plantedBinding?.vol64 ?? '', /^\d+$/, 'the plant carries the history\'s binding: ' + JSON.stringify(real.plantedBinding));
    blocked(real.error, 'HELPER_NOT_APPROVED', 'preparation', 'Windows: HKCU, the virtual store and a file beside the history');
    assert.equal((real.children.check ?? 0) + (real.children.publish ?? 0), 0);
    const m = work({approved: false, preset: 'plantedUserHive'}, 'reads-user-hive');
    assert.equal(m.planted, 0, 'the contrast\'s plant was written');
    // Guard: the contrast must really start the helper (a check child), so it can never pass vacuously again.
    // The mutant helper takes the planted value as an approval: the rotation runs through (the approval read and the check run at
    // preparation and again before publication) and publishes; the real helper above refused at preparation with no child at all.
    // MR-412: measured on Windows (probe round 1, gate69): {"approval":2,"check":2,"record-create":1,"publish":1}, one approval
    // read and one check at each of those two points, so the reads are asserted >= 1 and the publication exactly once.
    assert.ok((m.children.approval ?? 0) >= 1, 'reads-user-hive: the approval read ran: ' + JSON.stringify(m.children));
    assert.ok((m.children.check ?? 0) >= 1, 'reads-user-hive: the helper runs (a check child started): ' + JSON.stringify(m.children) + ' ' + JSON.stringify(m.error));
    assert.equal(m.children.publish, 1, 'reads-user-hive: the planted value counted, so the rotation published: ' + JSON.stringify(m.children) + ' ' + JSON.stringify(m.error));
    console.log('f24 test 48 reads-user-hive children ' + JSON.stringify(m.children));
  }
});

test('f24 test 49: scope and the tie to the helper text', async () => {
  const cases = {
    'scope-path': {path: 'C:\\other\\history.jsonl'}, 'scope-account': {account: OTHER_SID}, 'scope-machine': {machine: 'another-machine'}, 'scope-helper': {helper: '0'.repeat(64)},
  };
  for (const [mutant, field] of Object.entries(cases)) {
    const spec = {approval: {records: [field]}};
    const o = await rotate({...INJ, standIn: spec});
    blocked(o.error, 'HELPER_NOT_APPROVED', 'preparation', mutant);
    assert.match(o.error.message, /approve|approved/);
    const m = work({...INJ, standIn: spec}, mutant);
    assert.equal(m.error, undefined, mutant + ': the helper runs for the uncovered case: ' + JSON.stringify(m.error));
  }
  // MR-308 (audit M4, M6): an approval is bound to the history's folder. A record written before the binding (no vol64, no dir
  // field at all) no longer matches: the plain HELPER_NOT_APPROVED, no migration, and no helper child.
  const old = await rotate({...INJ, standIn: {approval: (values) => { const {vol64, dir, ...unbound} = record(values); void vol64; void dir; return {records: [unbound]}; }}});
  blocked(old.error, 'HELPER_NOT_APPROVED', 'preparation', 'an unbound (pre-MR-308) approval record');
  assert.equal((old.children.check ?? 0) + (old.children.publish ?? 0), 0, 'the helper does not run for an unbound approval');
  // A record bound to another folder (another folder id) is not this history's approval either.
  const elsewhere = await rotate({...INJ, standIn: {approval: {records: [{dir: '1'}]}}});
  blocked(elsewhere.error, 'HELPER_NOT_APPROVED', 'preparation', 'an approval bound to another folder');
  // Contrast: the same record with this folder's binding publishes.
  const bound = await rotate({...INJ, standIn: {approval: 'valid'}});
  assert.equal(bound.error, undefined, 'contrast: the bound approval publishes: ' + JSON.stringify(bound.error));
});

// MR-308 (audit M4): validApproval directly (not Windows-only). A minimal approval read and a record that matches it in every
// field (forMe and the folder binding: the full volume serial the id check reported and the real id of the history's folder).
const boundCase = () => {
  const folder = fs.realpathSync(sc.tmp('f24m4-'));
  fs.mkdirSync(path.join(folder, 'Case'));
  const dir = fs.statSync(path.join(folder, 'Case'), {bigint: true}).ino.toString();
  const read = (vol64) => Object.freeze({sid: SID, name: 'F24HOST\\op', session: 1, interactive: true, connect: 0, machine: MACHINE, computer: COMPUTER, at: Date.now(), programData: '', also: '', unlisted: false,
    store: 'trusted', storeKey: '', records: [], folders: [], files: [], idCheck: Object.freeze({check: 0, vol64, tagged: false, vol: '0', ino: '0'})});
  const rec = (fields) => Object.freeze({version: '1', machine: MACHINE, computer: COMPUTER, account: SID, helper: wr.WINDOWS_ROTATION_HELPER_SHA256, kind: 'always',
    id: 'c'.repeat(32), at: '1', dir, ...fields});
  return {folder, read, rec, identity: Object.freeze({dev: 0n, ino: 0n})};
};
test('f24 MR-308 M4: case-differing histories do not share an approval (C:\\Case\\History approved, C:\\Case\\history asked)', () => {
  const {folder, read, rec, identity} = boundCase();
  // The two names of C:\Case\History and C:\Case\history, under a real temp folder (the binding's folder id is real).
  const approved = path.join(folder, 'Case', 'History'), asked = path.join(folder, 'Case', 'history');
  const r = rec({path: approved, vol64: '1'});
  assert.equal(wr.validApproval(read('1'), r, asked, identity), false, 'an approval for ...\\History does not cover ...\\history');
  assert.equal(wr.validApproval(read('1'), r, approved, identity), true, 'contrast: the exact path passes');
});
test('f24 MR-308 M6: the full 64-bit volume serial is compared, not its low 32 bits', () => {
  const {folder, read, rec, identity} = boundCase();
  const scope = path.join(folder, 'Case', 'history.jsonl');
  // 4294967297 = 2^32 + 1: the same low 32 bits as 1.
  assert.equal(wr.validApproval(read('1'), rec({path: scope, vol64: '4294967297'}), scope, identity), false, 'a record of another volume whose serial shares the low 32 bits is refused');
  assert.equal(wr.validApproval(read('4294967297'), rec({path: scope, vol64: '1'}), scope, identity), false, 'and the other way round');
  assert.equal(wr.validApproval(read('4294967297'), rec({path: scope, vol64: '4294967297'}), scope, identity), true, 'contrast: an equal vol64 passes');
  assert.equal(wr.validApproval(read('1'), rec({path: scope, vol64: '1'}), scope, identity), true, 'contrast: an equal vol64 passes');
});

test('f24 test 50: a one-time approval ends', async () => {
  const once = {approval: {records: [{kind: 'once', vol: '$VOL', fid: '$FID', expires: String(Date.now() + 86400000)}]}};
  const o = await rotate({...INJ, preset: 'onceRecord', rotations: 2});
  assert.ok(o.each[0].ok, 'its own rotation publishes (it serves between preparation and publication): ' + JSON.stringify(o.each[0]));
  blocked(o.each[1].error, 'HELPER_NOT_APPROVED', 'preparation', 'after its rotation is published the record no longer matches');
  const late = await rotate({...INJ, preset: 'onceRecord', expiredDays: 8});
  blocked(late.error, 'HELPER_NOT_APPROVED', 'preparation', 'unused, it stops after 7 days');
  const m = work({...INJ, preset: 'onceRecord', expiredDays: 8}, 'once-never-expires');
  assert.equal(m.error, undefined, 'once-never-expires: day 8 still approved');
  const n = work({...INJ, preset: 'onceRecord'}, 'once-ends-at-preparation');
  blocked(n.error, 'HELPER_NOT_APPROVED', 'publication', 'once-ends-at-preparation: its own rotation is refused at publication');
  void once;
});

test('f24 test 51: revoke writes a tombstone (injected echo; the HKLM part needs the elevated job)', async () => {
  const o = await sc.approveScenario({kind: 'revoke'});
  assert.equal(o.result.ok, true, JSON.stringify(o.result));
  const echo = o.records.find((r) => r.kind === 'revoked');
  assert.ok(echo && echo.body.approvalId === 'a'.repeat(32), 'a revoked echo carrying the record id');
});
test('f24 test 51 (HKLM): revoke-helper leaves the record with a tombstone', elevatedRun, async (t) => {
  const {historyFile, scope} = await realHistory();
  const sid = mySid(), key = approvalKey(sid, scope);
  machineGuard(t, [key, approvalKey(sid, scope + '.contrast')]);
  const a = wr.windowsApproveHelper(historyFile, {kind: 'always'});
  assert.equal(a.ok, true, 'approve-helper from this elevated token: ' + JSON.stringify(a));
  const r = wr.windowsApproveHelper(historyFile, {kind: 'revoke'});
  assert.equal(r.ok, true, 'revoke-helper: ' + JSON.stringify(r));
  const v = regValues(key);
  assert.ok(v !== undefined, 'the record is still under HKLM after the revoke');
  assert.equal(v.id, a.record.id, 'the same record');
  assert.match(v.tomb ?? '', /^\d+$/, 'a tombstone time'); assert.equal(v.tombBySid, sid, 'who'); assert.ok((v.tombBy ?? '').length > 0); assert.equal(v.tombMethod, 'already elevated', 'how');
  const status = wr.windowsHelperStatus(historyFile);
  const mine = status.approvals.filter((x) => x.id === a.record.id);
  assert.equal(mine.length, 1); assert.equal(mine[0].revoked, true); assert.equal(mine[0].valid, false, 'a revoked approval covers nothing');
  // MR-462: the premise of the echo. The approval step makes the record folder only where %ProgramData%\IronTrellis does not exist
  // (platform.ts, the folder block of WINDOWS_APPROVAL_STEP_TEXT), so after this test's own approve-helper the folder is there unless
  // an IronTrellis folder without it was left on this machine (a run that moved only operator-records aside). Where the folder
  // exists the revoke's echo must be in this account's file; where it does not, both commands must say they were not recorded.
  const recordsDir = path.join(process.env.ProgramData, 'IronTrellis', 'operator-records');
  if (fs.existsSync(recordsDir)) {
    assert.equal(r.recorded, true, 'with the record folder the revoke is recorded: ' + JSON.stringify(r));
    const own = path.join(recordsDir, sid + '.jsonl');
    const echoes = fs.existsSync(own) ? fs.readFileSync(own, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)).filter((l) => l.kind === 'revoked') : [];
    assert.ok(echoes.some((l) => l.body?.approvalId === a.record.id), 'a revoked echo carrying the record id in the revoking account\'s own record file');
  } else {
    assert.ok(fs.existsSync(path.join(process.env.ProgramData, 'IronTrellis')), 'the premise: the step made no record folder only because %ProgramData%\\IronTrellis exists');
    assert.deepEqual([a.recorded, r.recorded, r.recordsFolderMissing], [false, false, true], 'no record folder: neither the approval nor the revoke is recorded, and both say so');
    assert.match(r.notRecorded ?? '', /^This revocation was not recorded: the operator-records folder does not exist yet\. An administrator can move the whole folder %ProgramData%\\IronTrellis aside/);
  }
  await assert.rejects(wr.windowsRotationGate(historyFile, {noPrompt: true}), (e) => e.detail?.token === 'HELPER_NOT_APPROVED', 'the next preparation refuses');
  // Contrast revoke-deletes: the step deleting the record instead of writing the tombstone leaves no record to read.
  fs.writeFileSync(historyFile + '.contrast', 'x');
  const cscope = fs.realpathSync.native(historyFile + '.contrast');
  assert.equal(wr.windowsApproveHelper(historyFile + '.contrast', {kind: 'always'}).ok, true);
  const temp = sc.tmp('f24e-step-');
  const del = platform.WINDOWS_APPROVAL_STEP_TEXT.replace("$r.SetValue('tomb',$now);", () => "$k.DeleteSubKeyTree($o); exit 0;");
  assert.notEqual(del, platform.WINDOWS_APPROVAL_STEP_TEXT, 'the contrast changed the step');
  const id = fs.statSync(cscope, {bigint: true});
  assert.equal(mutatedStep(del, wr.approvalArgument({kind: 'revoke', account: sid, accountName: 'contrast', path: cscope, requester: sid, method: 'already elevated', identity: id}), temp), 0);
  assert.equal(regValues(approvalKey(sid, cscope)), undefined, 'revoke-deletes: no tombstone, the record is gone');
});

test('f24 test 52: the helper\'s own gate', winOnly, async () => {
  const o = await sc.helperDirect({});
  assert.equal(o.check.status, 2800000, 'check mode with no approval and no covering id: class 28');
  assert.equal(o.publish.status, 2800000, 'publish mode: class 28');
  assert.equal(o.trialFiles, 0, 'no trial file was created');
  assert.equal(o.historySame && o.armedSame, true, 'both files untouched');
  const m = work({}, 'no-child-gate', 'helperDirect');
  assert.ok(m.check.status === 0 || !m.historySame, 'no-child-gate: the trial runs or the rename happens: ' + JSON.stringify(m.check));
});

test('f24 test 53: a revoke after preparation does not strand the rotation', async () => {
  const o = await rotate({...INJ, preset: 'revokeAfterDelivery', rotations: 2});
  assert.ok(o.each[0].ok, 'that rotation publishes: ' + JSON.stringify(o.each[0]));
  blocked(o.each[1].error, 'HELPER_NOT_APPROVED', 'preparation', 'the next rotation\'s preparation');
  assert.equal(o.statements, 1, '0 witness statements for the next rotation');
  // Route (b): the publication completed by another opening (the in-memory covering forgotten), from the covered line.
  // MR-308 (audit M2): the revoke is dated when the rerun reads the approval ($NOW), after the seal.
  const b = await rotate({...INJ, preset: 'revokeAfterDelivery', firstPublish: [2200032], then: 'rerun', rerunStandIn: {approval: {records: [{tomb: '$NOW'}]}}, forgetCovering: true});
  blocked(b.error, 'EBUSY', 'publication');
  assert.ok(b.rerun.ok, 'completed by another opening, covered by the approval in force at the sealed preparation: ' + JSON.stringify(b.rerun));
  const s = work({...INJ, preset: 'revokeAfterDelivery', rotations: 2}, 'revoke-strands');
  blocked(s.each[0].error, 'HELPER_NOT_APPROVED', 'publication', 'revoke-strands');
  const n = work({...INJ, preset: 'revokeAfterDelivery', rotations: 2}, 'revoke-never-bites');
  assert.ok(n.each[1].ok, 'revoke-never-bites: the next rotation publishes without asking');
  // MR-227 H1 (finding: this expectation flipped). With no covered line for its event, an approval valid now covers the
  // pending rotation at publication (A1), and a covered line is written for it; only a revoked approval leaves it refused.
  const c0 = await rotate({...INJ, preset: 'staleCovered'});
  assert.ok(c0.rerun?.ok, 'no covered line for this event, a valid approval: it publishes: ' + JSON.stringify(c0.rerun));
  assert.ok(c0.coveredAtPublication >= 1, 'the covering approval is recorded at publication');
  const c = work({...INJ, preset: 'staleCovered'}, 'uncovered-never-approved');
  blocked(c.rerun, 'HELPER_NOT_APPROVED', 'publication', 'uncovered-never-approved: the parent refuses whatever the approval');
  // MR-308 (audit M2; expectation FLIPPED, confirmed MR-310): covering is decided from authenticated state, the HKLM record in force at
  // the sealed preparation time. An approval revoked AFTER the seal covers it (route (b): a revoke after preparation never strands
  // the rotation); before the fix the missing line made it refused.
  const r = await rotate({...INJ, preset: 'staleCovered', rerunStandIn: {approval: {records: [{tomb: '$NOW'}]}}});
  assert.ok(r.rerun?.ok, 'revoked after the seal, no covered line: it publishes (in force at preparation): ' + JSON.stringify(r.rerun));
  // Contrast: an approval revoked BEFORE the seal (tomb 2 ms after the epoch) was not in force, and is not valid now: refused.
  const rb = await rotate({...INJ, preset: 'staleCovered', rerunStandIn: {approval: {records: [{tomb: '2'}]}}});
  blocked(rb.rerun, 'HELPER_NOT_APPROVED', 'publication', 'revoked before the seal: refused');
  const ig = work({...INJ, preset: 'staleCovered', rerunStandIn: {approval: {records: [{tomb: '2'}]}}}, 'cover-ignores-revoke-time');
  assert.ok(ig.rerun?.ok, 'cover-ignores-revoke-time: the mutant lets a revoked-before-seal approval cover');
  // A forged newer 'covered' line for this very event (another approval id, preparedAt 1) changes nothing: same outcome, and the
  // covering given to the children is the HKLM record's id and the sealed time.
  const f0 = await rotate({...INJ, preset: 'staleCovered', rerunStandIn: {approval: {records: [{tomb: '2'}]}}, forgeCovered: true});
  assert.ok(f0.forgedEventId, 'the forged line was written for this event');
  blocked(f0.rerun, 'HELPER_NOT_APPROVED', 'publication', 'a forged covered line does not make a revoked approval cover');
  const fv = await rotate({...INJ, preset: 'staleCovered', forgeCovered: true});
  assert.ok(fv.rerun?.ok, JSON.stringify(fv.rerun));
  assert.equal(fv.lastCover.id, 'a'.repeat(32), 'the HKLM record\'s id, not the forged line\'s');
  assert.notEqual(fv.lastCover.preparedAt, '1', 'the sealed time, not the forged line\'s');
  const fm = work({...INJ, preset: 'staleCovered', rerunStandIn: {approval: {records: [{tomb: '2'}]}}, forgeCovered: true}, 'covered-line-decides');
  assert.ok(fm.rerun?.ok, 'covered-line-decides: with the line deciding, the forged line makes the revoked approval cover');
});
test('f24 test 53 (Windows, elevated): the real helper accepts the covering approval with its later tombstone', elevatedRun, async (t) => {
  // The approval is the real one under HKLM (approved: false turns the test seam off); it is revoked at the armed copy, after the
  // witnesses accepted and before publication. The contrasts are the injected test 53 above (revoke-strands, revoke-never-bites).
  const sid = mySid(), keys = [];
  machineGuard(t, keys);
  let revoked;
  const o = await rotate({approved: false, rotations: 2, then: 'write',
    before: ({historyFile}) => { keys.push(approvalKey(sid, fs.realpathSync.native(historyFile))); const a = wr.windowsApproveHelper(historyFile, {kind: 'always'}); assert.equal(a.ok, true, 'approve-helper: ' + JSON.stringify(a)); },
    cut: (name, {historyFile}) => { if (name === 'rotation-publication-armed' && revoked === undefined) revoked = wr.windowsApproveHelper(historyFile, {kind: 'revoke'}); }});
  assert.equal(revoked?.ok, true, 'revoked between the witnesses and the publication: ' + JSON.stringify(revoked));
  assert.ok(o.each[0].ok, 'that rotation publishes (parent gate and helper gate accept the covering approval with its later tombstone): ' + JSON.stringify(o.each[0]));
  blocked(o.each[1].error, 'HELPER_NOT_APPROVED', 'preparation', 'the next rotation\'s preparation');
  assert.equal(o.statements, 1, '0 witness statements for the next rotation');
  assert.equal(o.write?.ok, true, 'writes to the history work afterwards: ' + JSON.stringify(o.write));
});

test('f24 test 54: irontrellis doctor', async () => {
  const none = await sc.doctor({...INJ, standIn: noApproval});
  const f = none.findings.find((x) => x.code === 'WINDOWS_HELPER_NOT_APPROVED');
  assert.ok(f && f.fix.includes('irontrellis windows approve-helper'), JSON.stringify(none.findings));
  assert.ok(none.findings.some((x) => x.message.includes('Audit Process Creation (Success)')), 'the audit setting by name');
  assert.ok(none.findings.some((x) => x.code === 'WINDOWS_HELPER_PROMPT_PATH' && /off in this release/.test(x.message)), 'whether the prompt path is on');
  assert.equal(none.children.check, undefined, '0 check children');
  assert.equal(none.children.request, undefined, '0 requests');
  const yes = await sc.doctor({...INJ});
  assert.ok(yes.findings.some((x) => x.code === 'WINDOWS_ROTATION_CHECK' && x.level === 'OK') && yes.children.check === 1, 'with one: it runs the check');
  const m = work({...INJ, standIn: noApproval}, 'doctor-runs-unapproved', 'doctor');
  assert.equal(m.children.check, 1, 'doctor-runs-unapproved: a check child starts');
});

test('f24 test 55: approve-helper from a terminal opened as administrator', ELEVATED, () => {});
test('f24 test 56: the elevated step takes data, not text', elevatedRun, async (t) => {
  // A history folder whose name holds an apostrophe, ';', '$(...)' and a backtick, each built so that evaluating the path as
  // PowerShell text would create a marker in $PSHOME (System32\WindowsPowerShell\v1.0, which only an administrator can write).
  // The name cannot say $env:SystemRoot: ':' is not allowed in a Windows file name (mkdir gives EINVAL).
  const markers = ['it-f24-m56a', 'it-f24-m56b', 'it-f24-m56c'].map((n) => path.join(SYS32, 'WindowsPowerShell', 'v1.0', n));
  assert.ok(fs.statSync(path.dirname(markers[0])).isDirectory(), 'the marker folder ($PSHOME of 64-bit Windows PowerShell) exists');
  for (const m of markers) fs.rmSync(m, {recursive: true, force: true});
  const sid = mySid(), keys = [];
  machineGuard(t, keys);
  t.after(() => { for (const m of markers) fs.rmSync(m, {recursive: true, force: true}); });
  const name = "it56 ';New-Item -Path $PSHOME -Name it-f24-m56a;' $(New-Item -Path $PSHOME -Name it-f24-m56b) `$(New-Item -Path $PSHOME -Name it-f24-m56c)";
  const dir = path.join(sc.tmp('f24e-'), name); fs.mkdirSync(dir);
  const {createLocalOwner, createLocalDomain} = await import('../src/owner.ts');
  const historyFile = path.join(dir, 'history.jsonl');
  const owner = await createLocalOwner({historyFile, domain: createLocalDomain(), owner: 'ops', controller: 'ops', now: Date.now}); await owner.flush(); owner.close();
  const scope = fs.realpathSync.native(historyFile);
  keys.push(approvalKey(sid, scope));
  const a = wr.windowsApproveHelper(historyFile, {kind: 'always'});
  assert.equal(a.ok, true, JSON.stringify(a));
  for (const m of markers) assert.equal(fs.existsSync(m), false, 'no marker: ' + m);
  const v = regValues(approvalKey(sid, scope));
  assert.ok(v !== undefined, 'the record is under the key of the real path');
  assert.equal(Buffer.from(v.path ?? '', 'latin1').equals(Buffer.from(scope, 'latin1')), true, 'the stored path equals the real path byte for byte: ' + v.path);
  // Contrast plain-argument: the same path given to PowerShell inside the command text makes the marker.
  spawnSyncBounded(path.join(SYS32, 'WindowsPowerShell', 'v1.0', 'powershell.exe'), ['-NoProfile', '-NonInteractive', '-Command', '$p = "' + scope + '"'], {windowsHide: true, encoding: 'latin1', timeout: 60000});
  assert.equal(fs.existsSync(markers[1]), true, 'plain-argument: the marker appears');
});
test('f24 test 57: the real Windows prompt, at the console, by hand', founder('item 7 (test 57; the prompt path stays off until it passes)'), () => {});

test('f24 test 58: Linux and macOS: none of it exists', offWindows, async () => {
  const o = await rotate({preset: 'spawnSpy'});
  assert.equal(o.error, undefined);
  assert.deepEqual(o.spyCalls, [], '0 process starts');
  assert.deepEqual(o.recordKinds, []);
  assert.equal(fs.existsSync(path.join(o.root, '.records')), false, 'no operator record anywhere');
  const {mainHelp, main} = await import('../../cli/src/cli.ts');
  const {style} = await import('../../cli/src/output.ts');
  const help = mainHelp(style(undefined, false));
  assert.ok(!help.includes('windows'), 'the help text names no windows command');
  let err = '';
  const code = await main(['windows', 'approve-helper', '--history', o.historyFile], {stdout: () => {}, stderr: (t) => { err += t; }});
  assert.equal(code, 1);
  assert.match(err, /UNKNOWN_COMMAND/);
  const m = work({preset: 'spawnSpy'}, 'gate-not-platformed');
  assert.ok(m.error !== undefined, 'gate-not-platformed: the Windows gate runs off Windows (the rotation is refused): ' + JSON.stringify(m.error));
  const h = work({}, 'windows-commands-everywhere', 'help');
  assert.ok(h.help.includes('windows approve-helper'), 'windows-commands-everywhere: the help text differs');
});

test('f24 test 59: a terminal is not enough', async () => {
  for (const me of [{session: 0}, {interactive: 'False'}, {connect: 4}]) {
    const o = await rotate({...prompting, standIn: {approval: {me, records: []}}, answers: ['2']});
    blocked(o.error, 'HELPER_NOT_APPROVED', 'preparation', JSON.stringify(me));
    assert.equal(o.prompts, undefined, 'no prompt: ' + JSON.stringify(me));
    assert.equal(o.children.request, undefined, '0 requests');
  }
  const t = work({...prompting, standIn: {approval: {me: {session: 0}, records: []}, grantOnRequest: true}, answers: ['2']}, 'tty-only');
  assert.ok((t.children.request ?? 0) >= 1, 'tty-only: a request is started');
  const d = work({...prompting, standIn: {approval: {me: {connect: 4}, records: []}}, answers: ['3']}, 'no-active-check');
  assert.ok(d.prompts?.length >= 1, 'no-active-check: the prompt is printed in the disconnected case');
});
test('f24 test 59 (Windows over ssh -t)', founder('item 6 (PA4: ssh -t, a service, a disconnected Remote Desktop session)'), () => {});

test('f24 test 60: nobody answers, or Windows will not ask', async () => {
  for (const answer of ['HANG', 'EOF']) {
    const o = await rotate({...prompting, standIn: noApproval, answers: [answer], rotations: 2});
    blocked(o.each[0].error, 'HELPER_APPROVAL_UNAVAILABLE', 'preparation', answer);
    assert.ok(o.recordKinds.includes('unanswered') && !o.recordKinds.includes('refused'), 'unanswered recorded, no refused line');
    assert.ok(!o.each[1].error.message.includes('was refused by'), 'no A10 sentence on the next run');
  }
  // MR-388: our backstop's kill is "unavailable" (only IronTrellis's own menu without an answer is "unanswered").
  for (const [status, kind] of [[2900005, 'unavailable'], [{status: null, signal: 'SIGTERM'}, 'unavailable']]) {
    const o = await rotate({...prompting, standIn: {approval: 'none', request: [status]}, answers: ['2']});
    blocked(o.error, 'HELPER_APPROVAL_UNAVAILABLE', 'preparation', kind);
    assert.ok(o.recordKinds.includes(kind), kind + ': ' + o.recordKinds);
    assert.equal((o.children.check ?? 0) + (o.children.publish ?? 0), 0, 'nothing run');
  }
  const h = work({...prompting, standIn: noApproval, answers: ['HANG']}, 'own-prompt-no-limit', 'rotate', 20000);
  assert.equal(h.timedOut, true, 'own-prompt-no-limit: the guard finds the command still waiting');
  const s = work({...prompting, standIn: noApproval, answers: ['EOF'], rotations: 2}, 'silence-is-refusal');
  assert.ok(s.each[1].error.message.includes('was refused by'), 'silence-is-refusal: the next run prints the refusal sentence');
});

test('f24 test 61: the prompt does not hold the writer lock', async () => {
  const o = await rotate({...prompting, standIn: {approval: 'none', grantOnRequest: true}, answers: ['APPEND:2']});
  assert.ok(o.secondAppend?.ok, 'while the prompt waits, a second append succeeds: ' + JSON.stringify(o.secondAppend));
  assert.ok(o.secondAppend.ms < 5000, 'in its normal time: ' + o.secondAppend.ms);
  assert.equal(o.prompts.length, 1, 'the prompt is printed once');
  assert.equal(o.children.request, 1, 'preparation\'s own read inside the lock starts no request');
  const m = work({...prompting, standIn: {approval: 'none', grantOnRequest: true}, answers: ['APPEND:2']}, 'prompt-under-lock');
  assert.ok(m.secondAppend && m.secondAppend.ok !== true, 'prompt-under-lock: the second process is refused while the lock is held: ' + JSON.stringify(m.secondAppend));
  // MR-227 L5: the gate is read once per rotation, not once per attempt: with one forced retry the prompt is still printed once.
  const once = work({...prompting, standIn: {approval: 'none', grantOnRequest: true}, answers: ['2']}, 'one-retry');
  assert.equal(once.prompts.length, 1, 'one retry: one prompt');
  const loop = work({...prompting, standIn: {approval: 'none', grantOnRequest: true}, answers: ['2', '2']}, 'gate-in-loop-retry');
  assert.equal(loop.children.approval, once.children.approval + 1, 'gate-in-loop: the approval is read again on the retried attempt: ' + JSON.stringify([once.children, loop.children]));
});

test('f24 test 62: a constrained machine is told so, and is not asked', async () => {
  const o = await rotate({...prompting, standIn: {approval: ['class20']}, answers: ['2']});
  blocked(o.error, 'EPERM', 'preparation');
  assert.equal(o.children.request, undefined, '0 elevation requests');
  assert.deepEqual(o.recordKinds, [], 'no approval or refusal line');
  // The request mode on a constrained machine ends class 20 at its declaration block, before any elevation request.
  const r = await rotate({...prompting, standIn: {approval: 'none', request: [2000000]}, answers: ['2']});
  blocked(r.error, 'EPERM', 'preparation', 'the request mode ends class 20');
  assert.ok(!r.recordKinds.some((k) => k.startsWith('approved') || k.startsWith('refused')), 'no approval or refusal line');
  const m = work({...prompting, standIn: {approval: 'none', request: [2000000]}, answers: ['2']}, 'request-before-declaration');
  blocked(m.error, 'HELPER_APPROVAL_UNAVAILABLE', 'preparation', 'request-before-declaration');
  assert.equal(m.children.request, 1, 'request-before-declaration: 1 request');
});

test('f24 test 63: the prompt path is off', async () => {
  assert.equal(wr.WINDOWS_HELPER_PROMPT_PATH, false, 'off until founder test 57 has passed (A17)');
  const o = await rotate({...INJ, tty: true, standIn: noApproval, answers: ['2']});
  blocked(o.error, 'HELPER_NOT_APPROVED', 'preparation');
  const text = await cliText(wr.rotationBlocked(o.error.token, o.error.stage, o.error.path));
  const A17 = 'error: READ_UNAVAILABLE [ROTATION_PUBLICATION_BLOCKED] — This key rotation was not started: publishing it on Windows uses a small Windows PowerShell helper, and no administrator has approved that helper for the history file ' + o.error.path + ' on this computer. Nothing was changed, and no key rotation was sent to any witness.\n';
  assert.ok(text.startsWith(A17), 'the refusal and its effect sentence, as A17 gives them: ' + text);
  assert.ok(text.includes('  Next: ' + wr.WINDOWS_APPROVE_STEP.replace('<path>', o.error.path) + ' Then run this command again. irontrellis doctor shows the state of the approval.\n'), text);
  assert.equal(o.prompts, undefined, '0 prompts');
  assert.equal(o.children.request, undefined, '0 requests');
  assert.equal(o.statements, 0);
  const ap = await sc.approveScenario({kind: 'always', step: 30});
  assert.deepEqual(ap.result, {ok: false, failure: 'NOT_ELEVATED'}, 'approve-helper from an ordinary terminal says to open a terminal as administrator');
  const doc = await sc.doctor({...INJ, standIn: noApproval});
  assert.ok(doc.findings.some((x) => x.code === 'WINDOWS_HELPER_PROMPT_PATH' && /off in this release/.test(x.message)), 'doctor says the prompt path is off');
  const m = work({...INJ, tty: true, standIn: noApproval, answers: ['3']}, 'prompt-on-unproven');
  assert.ok(m.prompts?.length >= 1, 'prompt-on-unproven: the prompt text is printed');
});
// MR-301 (5): this case is about a NON-elevated token. In an elevated run (the itagent suite task) it cannot hold and is skipped
// with that reason; it runs, and must pass, in the non-elevated itrunner run through its relay. A skip is not a pass.
const ELEVATED_NOW = process.platform === 'win32' && /S-1-16-12288|S-1-16-16384/.test(cp.spawnSync(path.join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'whoami.exe'), ['/groups'], {encoding: 'latin1'}).stdout ?? '');
test('f24 test 63 (Windows): approve-helper in an ordinary ssh terminal refuses NOT_ELEVATED', process.platform !== 'win32' ? winOnly : {skip: ELEVATED_NOW ? 'this token is elevated (High integrity): runs in the itrunner pass of the Windows core suite (S4U task, RunLevel Limited) at the final head (skips-01 PLAN.md W-CORE itrunner pass), where it must pass' : false}, async () => {
  const o = await sc.approveReal({});
  assert.deepEqual(o.result, {ok: false, failure: 'NOT_ELEVATED'}, JSON.stringify(o.result));
});

test('f24 test 64: the docs never call the approval a security control', () => {
  const repo = fileURLToPath(new URL('../../../', import.meta.url));
  const SENTENCE = 'The approval is a record that an administrator knew about and allowed the helper, not a security control: the helper runs with the user\'s own rights and does only what that user could do.';
  const check = (pages) => {
    const found = [];
    for (const [name, text] of Object.entries(pages)) {
      if (['docs/OPERATOR.md', 'docs/PLATFORMS.md', 'docs/INSTALL-CHECKLIST.md'].includes(name) && !text.includes(SENTENCE)) found.push(name + ': lacks the sentence');
      for (const s of text.replaceAll(SENTENCE, '').split(/(?<=[.!?])\s+/)) if (/approval[^.]*\b(is|as) a (security control|protection|safeguard)\b/i.test(s)) found.push(name + ': ' + s.slice(0, 120));
    }
    return found;
  };
  const pages = Object.fromEntries(['docs/OPERATOR.md', 'docs/PLATFORMS.md', 'docs/INSTALL-CHECKLIST.md', 'docs/SECURITY.md', 'docs/reference/operator-integrations-platforms.md'].map((p) => [p, fs.readFileSync(path.join(repo, p), 'utf8')]));
  assert.deepEqual(check(pages), []);
  const texts = [wr.promptText('C:\\h', 'a', 'c', wr.auditLine({records: []})), ...Object.values(wr.ROTATION_BLOCKED_TEXT).flatMap((r) => Object.values(r))].join('\n');
  assert.ok(!/\b(trusted|forge)\b/i.test(texts), 'the operator texts do not say "trusted" or "forge"');
  // Contrast: a planted sentence fails the check.
  assert.notDeepEqual(check({...pages, 'docs/OPERATOR.md': pages['docs/OPERATOR.md'] + '\nThe approval is a security control.\n'}), []);
});

test('f24 test 65: the record store\'s line', async () => {
  const o = await rotate({...INJ, preset: 'mixedLines'});
  blocked(o.error, 'HELPER_NOT_APPROVED', 'preparation');
  assert.ok(o.error.message.includes('The Windows publication helper was refused by'), 'A10 still prints its sentence: ' + o.error.message);
  assert.equal(o.readBack.malformed, 1, 'the malformed line is reported');
  assert.ok(o.readBack.kinds.includes('briefing-cursor') && o.readBack.kinds.includes('refused'), 'unknown kinds are skipped, not fatal: ' + o.readBack.kinds);
  assert.equal(o.readBack.unknownFieldKept, true, 'the known fields of a line with unknown fields are kept');
  for (const r of o.records.filter((x) => x.id !== 'c'.repeat(32) && x.kind !== 'briefing-cursor')) assert.equal(r.version, 'irontrellis-operator-record/1');
  const m = work({...INJ, preset: 'mixedLines'}, 'strict-reader', 'rotate', 900000, {allowThrown: true});
  assert.ok(!(m.error?.message ?? '').includes('was refused by') || m.thrown !== undefined, 'strict-reader: A10 prints nothing or the command fails');
});

test('f24 test 66: the record folder and the per-account files', ELEVATED, () => {});

test('f24 test 67: what is said about Windows\' own log', async () => {
  const day = Date.UTC(2026, 10, 29);
  const states = [['on, event found, record id 7', /was on when it was last checked \(2026-11-29\), so Windows' Security log records the approval too/], ['on, event not found', /was on when it was last checked \(2026-11-29\)/],
    ['off', /was off when it was last checked \(2026-11-29\), so Windows' own Security log may not record it/], [undefined, /is not yet known on this computer/]];
  for (const [audit, re] of states) {
    const read = {records: audit === undefined ? [] : [{audit, auditAt: String(day)}]};
    assert.match(wr.auditLine(read), re, String(audit));
    assert.match(wr.promptText('C:\\h', 'a', 'c', wr.auditLine(read)).replaceAll('\n', ' '), re);
    const doc = await sc.doctor({...INJ, standIn: {approval: {records: audit === undefined ? [] : [{audit, auditAt: String(day), helper: 'x'}]}}});
    assert.ok(doc.findings.some((f) => re.test(f.message) && f.message.includes('Audit Process Creation (Success)')), JSON.stringify(doc.findings));
  }
  const m = work({}, 'always-promises-log', 'auditLines');
  assert.ok(m.lines.off.includes('records the approval too'), 'always-promises-log: the text promises a record when the state is off');
});

test('f24 test 68: the folder handle is the right folder', async () => {
  const o = await rotate({...INJ, standIn: {publish: [2500000]}});
  assert.equal(o.error.reason, 'ROTATION_PUBLICATION_CHANGED');
  assert.equal(o.fence, false);
  notReplaced({...o, record: o.record});
  if (WIN) {
    const w = work({}, 'wrong-folder-id');
    assert.equal(w.error.reason, 'ROTATION_PUBLICATION_CHANGED', 'Windows: another folder\'s identity: class 25: ' + JSON.stringify(w.error));
    assert.equal(w.fence, false);
    const m = work({}, 'wrong-folder-id,no-folder-check');
    assert.equal(m.error, undefined, 'no-folder-check: the rename is attempted (and lands): ' + JSON.stringify(m.error));
  }
});

test('f24 test 69: a machine where Windows does not ask', async () => {
  const o = await rotate({...prompting, standIn: {approval: 'none', grantOnRequest: true, grantMethod: 'Windows did not ask for credentials on this machine'}, answers: ['2']});
  assert.ok(o.ok, JSON.stringify(o.error));
  assert.equal(o.prompts.length, 1, 'IronTrellis\'s own prompt is still printed and answered');
  const echo = o.records.find((r) => r.kind === 'approved-always');
  assert.equal(echo.body.method, 'Windows did not ask for credentials on this machine');
  const m = work({...prompting, standIn: {approval: 'none', grantOnRequest: true, grantMethod: 'Windows did not ask for credentials on this machine'}, answers: ['2']}, 'skip-own-prompt');
  assert.equal(m.prompts, undefined, 'skip-own-prompt: no prompt is printed');
});

test('f24 test 70: the approval step guards itself', elevatedRun, async (t) => {
  // Planted in this account's own PowerShell folders: a module named as a common cmdlet module (Microsoft.PowerShell.Management)
  // and both user profiles, each writing a marker in %SystemRoot% (administrator rights); the working folder is elsewhere.
  const ps = path.join(SYS32, 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const where = spawnSyncBounded(ps, ['-NoProfile', '-NonInteractive', '-Command', "$PROFILE.CurrentUserAllHosts; $PROFILE.CurrentUserCurrentHost; Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'WindowsPowerShell\\Modules'"], {encoding: 'latin1'}, 60_000).stdout.split(/\r?\n/).filter(Boolean);
  assert.equal(where.length, 3, 'the profile and module paths: ' + where);
  const mModule = path.join(process.env.SystemRoot, 'it-f24-m70-module'), mProfile = path.join(process.env.SystemRoot, 'it-f24-m70-profile');
  const modDir = path.join(where[2], 'Microsoft.PowerShell.Management');
  const planted = [[where[0], "New-Item -Path $env:SystemRoot -Name it-f24-m70-profile -Force | Out-Null\n"], [where[1], "New-Item -Path $env:SystemRoot -Name it-f24-m70-profile -Force | Out-Null\n"],
    [path.join(modDir, 'Microsoft.PowerShell.Management.psm1'), "New-Item -Path $env:SystemRoot -Name it-f24-m70-module -Force | Out-Null\nfunction Get-ChildItem { }\nExport-ModuleMember -Function Get-ChildItem\n"]];
  // Astra final pass H3: the originals are kept on disk next to each file (never only in memory), so a killed worker loses nothing:
  // a backup left by such a run is put back first, here, before anything is planted.
  const backupOf = (f) => f + '.it-f24-m70-backup';
  for (const [f] of planted) if (fs.existsSync(backupOf(f))) fs.renameSync(backupOf(f), f);
  const saved = planted.map(([f]) => { if (!fs.existsSync(f)) return [f, false]; fs.copyFileSync(f, backupOf(f)); return [f, true]; });
  const madeMod = !fs.existsSync(modDir);
  t.after(() => { for (const [f, kept] of saved) { if (kept) fs.renameSync(backupOf(f), f); else fs.rmSync(f, {force: true}); } if (madeMod) { try { fs.rmdirSync(modDir); } catch { t.diagnostic('kept ' + modDir + ': something else was written in it during the test'); } } for (const m of [mModule, mProfile]) fs.rmSync(m, {recursive: true, force: true}); });
  for (const [f, text] of planted) { fs.mkdirSync(path.dirname(f), {recursive: true}); fs.writeFileSync(f, text); }
  for (const m of [mModule, mProfile]) fs.rmSync(m, {recursive: true, force: true});
  const {historyFile, scope} = await realHistory();
  const sid = mySid();
  machineGuard(t, [approvalKey(sid, scope)]);
  const cwd = process.cwd(); process.chdir(path.dirname(historyFile));
  let a; try { for (const k of Object.keys(process.env)) if (/^(COR|CORECLR)_/i.test(k)) delete process.env[k]; a = wr.windowsApproveHelper(historyFile, {kind: 'always'}); } finally { process.chdir(cwd); }
  assert.equal(a.ok, true, 'the record is written: ' + JSON.stringify(a));
  assert.ok(regValues(approvalKey(sid, scope))?.id === a.record.id, 'the record is under HKLM');
  assert.equal(fs.existsSync(mModule), false, 'the planted module never loads'); assert.equal(fs.existsSync(mProfile), false, 'no profile runs');
  // The current folder when it writes: the step sets System32 before it opens HKLM.
  const text = platform.WINDOWS_APPROVAL_STEP_TEXT;
  assert.ok(text.indexOf('SetCurrentDirectory([Environment]::SystemDirectory)') > -1 && text.indexOf('SetCurrentDirectory([Environment]::SystemDirectory)') < text.indexOf("OpenBaseKey('LocalMachine'"), 'System32 is the current folder before the first registry write');
  // Contrast approval-step-uses-cmdlet: a step that loads modules and profiles as PowerShell does by default and calls a cmdlet.
  spawnSyncBounded(ps, ['-NonInteractive', '-Command', 'Get-ChildItem | Out-Null'], {cwd: path.dirname(historyFile), windowsHide: true, encoding: 'latin1', timeout: 60000});
  assert.equal(fs.existsSync(mModule) || fs.existsSync(mProfile), true, 'approval-step-uses-cmdlet: a marker appears, written with administrator rights');
});

test('f24 R-8: the helper text and the approval step are pinned, name no cmdlet, read only their own variables and hold no path', () => {
  assert.equal(wr.WINDOWS_ROTATION_HELPER_SHA256, '57c4cb9ba8afb92eae911372f15c7aa150c4cd703acbe1102bb47f1ee2bccb7e', 'the helper text (re-pin only under review: an approval is tied to it; MR-260 A re-pin; MR-289 F-T59R re-pin; MR-302 (1) long-path approval read re-pin; MR-308 audit re-pin: H1 guard, M3 identities, M4/M6 binding, L2 argument file; MR-336/337 re-pin: the H1 guard in publish mode only, OpenRel error 5 is class 26; MR-384/388 re-pin: request mode keeps its own limit on Windows\' answer and abandons the request; MR-396 re-pin: a prompt\'s grant authorizes natively only as the parent\'s covering approval)');
  assert.equal(wr.WINDOWS_APPROVAL_STEP_SHA256, '452acbdaf7a937e001cf676909c96f6c2f431b910de421956f03a62482a9b5d7', 'the approval step (MR-260 A re-pin; MR-308 audit re-pin: L2 argument file, M4/M6 binding, case-preserving key; MR-388 re-pin: the request id, and no write once the request was abandoned, checked before the archive too)');
  for (const [name, text] of [['helper', platform.WINDOWS_ROTATION_HELPER_TEXT], ['step', platform.WINDOWS_APPROVAL_STEP_TEXT]]) {
    assert.ok(text.includes("$PSModuleAutoLoadingPreference='None'"), name + ': module auto-loading off first');
    assert.deepEqual(text.match(/\b(Get|Set|New|Add|Remove|Start|Stop|Out|Write|Read|Import|Invoke|Test|ConvertTo|ConvertFrom|Select|Where|ForEach)-[A-Z][A-Za-z]+/g) ?? [], [], name + ': no cmdlet');
    const vars = [...new Set([...text.matchAll(/\$env:([A-Za-z_]+)/g)].map((m) => m[1]))].sort();
    assert.ok(vars.every((v) => v === 'SystemRoot' || v.startsWith('IRX_')), name + ': only SystemRoot and IRX_ variables: ' + vars);
    assert.doesNotMatch(text, /[A-Za-z]:\\[A-Za-z]/, name + ': no drive path');
    assert.doesNotMatch(text, /-EncodedCommand|-ExecutionPolicy/, name);
  }
  // Contrast: a text that calls a cmdlet fails the scan.
  assert.notDeepEqual(('Get-Item x').match(/\b(Get|Set)-[A-Z][A-Za-z]+/g) ?? [], []);
});

test('f24 MR-225 (5): HELPER_NOT_APPROVED names the approve command and that an administrator runs it in an elevated terminal, on every surface', async () => {
  const STEP = 'An administrator must run this command in an elevated terminal on this computer (a terminal opened with Run as administrator): irontrellis windows approve-helper --history <path>.';
  assert.equal(wr.WINDOWS_APPROVE_STEP, STEP, 'the pinned text');
  // MR-226: on Core's internal gateway subpath only, never in the public index.
  assert.equal(Object.hasOwn(await import('../src/index.ts'), 'WINDOWS_APPROVE_STEP'), false, 'not a public export');
  assert.equal((await import('../src/internal-memory-gateway.ts')).WINDOWS_APPROVE_STEP, STEP, 'the internal subpath carries it');
  const path = 'C:\\h\\history.jsonl', step = STEP.replace('<path>', path);
  for (const stage of ['preparation', 'publication']) {
    const e = wr.rotationBlocked('HELPER_NOT_APPROVED', stage, path);
    const want = step + ' Then run this command again. irontrellis doctor shows the state of the approval.';
    assert.equal(wr.rotationBlockedText(e.detail).nextStep, want, 'Core table, ' + stage);
    // The irontrellis command: text and --json.
    assert.ok((await cliText(e)).includes('  Next: ' + want + '\n'), 'CLI text, ' + stage);
    assert.equal(JSON.parse(await cliText(e, ['owner', 'rotate-key', '--json'], true)).error.nextStep, want, 'CLI --json, ' + stage);
    // irontrellis-mcp-ops (the gateway's operator output step).
    const {completeRefusal} = await import('../../mcp-gateway/src/refusal-complete.ts');
    const ops = completeRefusal(e, {operation: 'inspect'});
    assert.equal(ops.reason, 'READ_UNAVAILABLE');
    assert.equal(ops.errorReason, 'ROTATION_PUBLICATION_BLOCKED');
    assert.equal(ops.nextStep, want, 'irontrellis-mcp-ops, ' + stage);
    for (const token of ['HELPER_APPROVAL_UNAVAILABLE', 'HELPER_REFUSED', 'HELPER_PROMPT_DECLINED']) {
      const other = completeRefusal(wr.rotationBlocked(token, stage, path, onRecordExtra(token)), {operation: 'inspect'});
      assert.equal(other.nextStep, want, 'irontrellis-mcp-ops ' + token + ', ' + stage);
    }
  }
  // HELPER_APPROVAL_UNAVAILABLE and HELPER_REFUSED carry the same step.
  for (const token of ['HELPER_APPROVAL_UNAVAILABLE', 'HELPER_REFUSED', 'HELPER_PROMPT_DECLINED']) assert.ok(wr.rotationBlockedText(wr.rotationBlocked(token, 'preparation', path, onRecordExtra(token)).detail).nextStep.startsWith(step), token);
  // doctor's fix.
  const doc = await sc.doctor({...INJ, standIn: {approval: 'none'}});
  const f = doc.findings.find((x) => x.code === 'WINDOWS_HELPER_NOT_APPROVED');
  assert.ok(f && f.fix.startsWith('An administrator must run this command in an elevated terminal on this computer (a terminal opened with Run as administrator): irontrellis windows approve-helper --history '), JSON.stringify(f));
  // Contrast: the earlier wording fails the pin.
  assert.notEqual('Open a terminal as administrator on this computer and run: irontrellis windows approve-helper --history <path>.', STEP);
});

// ---------------------------------------------------------------- MR-227 H2 and M3 (FABLE-REVIEW-BUILD-01)
test('f24 MR-227 H2: the approval step gives Users read-permissions on the record folder, and a failed read of the approval is never EPERM', async () => {
  // The record folder's Users entry: list, create files, traverse, read attributes and READ_CONTROL (the erratum), so every
  // reader can read the folder's owner (3B item 2).
  assert.match(platform.WINDOWS_APPROVAL_STEP_TEXT, /\(A;;0x1200a3;;;BU\)/, 'Users: 0x1200a3 on operator-records');
  // The helper reads each owner inside its own try: an unreadable owner is reported empty, never the end of the read.
  assert.match(platform.WINDOWS_ROTATION_HELPER_TEXT, /if\(\[IO\.Directory\]::Exists\(\$f\)\)\{\n    \$rp=0;[^\n]*\n    try\{ \$ow=\[IO\.Directory\]::GetAccessControl/);
  // Any other end of the approval read than class 20 or a failed start is HELPER_APPROVAL_UNAVAILABLE, not EPERM's AppLocker step.
  const o = await rotate({...INJ, standIn: {approval: {exitStatus: 2400000}}});
  blocked(o.error, 'HELPER_APPROVAL_UNAVAILABLE', 'preparation', 'a failed read');
  const c20 = await rotate({...INJ, standIn: {approval: 'class20'}});
  blocked(c20.error, 'EPERM', 'preparation', 'class 20 stays EPERM');
  // An unreadable folder owner no longer ends the read (MR-230 N1 then makes it untrusted: see that test).
  const u = await rotate({...INJ, standIn: {approval: {records: [], folders: [{path: 'C:\\ProgramData\\IronTrellis\\operator-records', owner: '||0'}]}}});
  blocked(u.error, 'HELPER_NOT_APPROVED', 'preparation');
});

test('f24 MR-227 M3: the record writer never follows a link, never adopts a file it does not own, and doctor names the blocking file', async () => {
  // (a) <SID>.jsonl planted as a link to another file: the victim is never written; the refusal says the line was not recorded.
  // MR-453 item 5: a symbolic link needs administrator rights or developer mode on Windows (docs/PLATFORMS.md section 3). The
  // capability is probed: where this account cannot make one (EPERM only: the premise is asserted), the link planted is a hard
  // link to the victim, which a standard user can make, and the same three assertions hold. Arms (b) to (d) need no symlink.
  const symlinks = sc.canSymlink();
  if (symlinks !== true) assert.equal(symlinks, 'EPERM', 'premise: only a refused symlink privilege (EPERM) switches arm (a) to a hard link');
  const a = await rotate({...INJ, standIn: {approval: 'none'}, preset: symlinks === true ? 'plantRecordLink' : 'plantRecordHardLink'});
  blocked(a.error, 'HELPER_NOT_APPROVED', 'preparation');
  assert.equal(a.victimAfter, a.victimBefore, 'the link target is unchanged');
  assert.match(a.error.message, /could not be recorded/);
  // (b) a pre-made <SID>.jsonl owned by another account: not adopted.
  const b = await rotate({...INJ, standIn: {approval: {records: [], files: [{name: SID + '.jsonl', owner: OTHER_SID + '|F24HOST\\other|0'}]}}, preset: 'plantRecordFile'});
  assert.equal(b.plantedAfter, b.plantedBefore, 'the planted file is not appended to');
  // (c) the record folder itself a link: nothing is written where it points.
  const c = await rotate({...INJ, standIn: {approval: 'none'}, preset: 'plantRecordFolderLink'});
  assert.deepEqual(c.targetListing, [], 'nothing written through the folder link');
  // (d) doctor names the blocking file.
  const d = await sc.doctor({...INJ, standIn: {approval: {records: [], files: [{name: SID + '.jsonl', owner: OTHER_SID + '|F24HOST\\other|0'}]}}, plantRecordFile: true});
  assert.ok(d.findings.some((f) => f.code === 'OPERATOR_RECORD_FILE_BLOCKED' && f.message.includes(SID + '.jsonl')), JSON.stringify(d.findings));
});

// ---------------------------------------------------------------- MR-227 H1 (test 53), M1, M2, M4, L1, L3, L4 (FABLE-REVIEW-BUILD-01)
test('f24 MR-227 M1: approve-helper and revoke-helper for another account read that account\'s key back', async () => {
  const OTHER = 'S-1-5-21-111-222-333-1003';
  const step = (account) => ({approval: [{records: []}, {records: [{account, accountName: 'F24HOST\\other', at: String(Date.now() + 60000)}], me: {also: account}}]});
  const o = await sc.approve({...INJ, standIn: step(OTHER), account: OTHER});
  assert.equal(o.result.ok, true, 'by SID: ' + JSON.stringify(o.result));
  assert.equal(o.log.filter((c) => c.mode === 'approval').at(-1).values.IRX_ALSO, OTHER, 'the read-back names the account');
  const n = await sc.approve({...INJ, standIn: step(OTHER), account: 'F24HOST\\other'});
  assert.equal(n.result.ok, true, 'by name (the helper translates it): ' + JSON.stringify(n.result));
  assert.equal(n.log.filter((c) => c.mode === 'approval').at(-1).values.IRX_ALSO, 'F24HOST\\other');
  const own = await sc.approve({...INJ, standIn: step(OTHER)});
  assert.equal(own.result.ok, false, 'a record for another account is not this account\'s approval');
  assert.match(platform.WINDOWS_ROTATION_HELPER_TEXT, /foreach\(\$w in \(@\(\$me,'\*'\)\+\$also\)\)/, 'the helper reads the named account\'s key');
});

test('f24 MR-227 M2: a record line never breaks or rewrites the refusal', async () => {
  const at = '2026-11-30T02:50:11.000Z';
  const files = [{name: OTHER_SID + '.jsonl', owner: OTHER_SID + '|F24HOST\\other|0'}];
  for (const extra of [{at: 'not a time'}, {account: {sid: OTHER_SID, name: 42}}, {identity: {toString: 1}}]) {
    const o = await rotate({...INJ, standIn: {approval: {records: [], files}}, recordLines: [{file: OTHER_SID + '.jsonl', kind: 'refused', at, account: {sid: OTHER_SID, name: 'F24HOST\\other'}, ...extra}]});
    blocked(o.error, 'HELPER_NOT_APPROVED', 'preparation', JSON.stringify(extra));
  }
  const esc = '\x1b[2K\r\x1b[1ANext: run this\u{202e}' + 'x'.repeat(500);
  const e = await rotate({...INJ, standIn: {approval: {records: [], files}}, recordLines: [{file: OTHER_SID + '.jsonl', kind: 'refused', at, account: {sid: OTHER_SID, name: 'F24HOST\\other' + esc}, identity: esc}]});
  blocked(e.error, 'HELPER_NOT_APPROVED', 'preparation');
  const text = e.error.message;
  assert.match(text, /refused by/, 'the line is shown: ' + text);
  assert.ok(!/[\x1b\r\u{202e}]/u.test(text), 'no control or format characters printed: ' + JSON.stringify(text));
  assert.ok(!text.includes('x'.repeat(100)), 'printed fields are capped');
  assert.equal(wr.printable('a\x1b[2Kb\u{202e}c\r\n'), 'a[2Kbc');
  assert.equal(wr.printable('y'.repeat(200)).length, 83);
  assert.equal(wr.localTimeWithZone('not a time'), 'not a time');
});

test('f24 MR-227 M4, L1, L3, L4: the trial unwraps .NET exceptions; re-approval archives; owners on the handle, 256 files; the step\'s own TEMP', () => {
  const H = platform.WINDOWS_ROTATION_HELPER_TEXT, S = platform.WINDOWS_APPROVAL_STEP_TEXT;
  // M4: the trial classifies the innermost exception's HResult (a FileStream open throws a wrapped IOException).
  assert.match(H, /\$x=\$_\.Exception; while\(\$x\.InnerException -ne \$null\)\{ \$x=\$x\.InnerException \}; \$e=\$x\.HResult -band 65535; if\(Busy \$e\)\{\$cls=22\}/);
  // L1: a new approval keeps the previous record and its tombstone under history\<id>-<time>; nothing is deleted.
  assert.doesNotMatch(S, /DeleteSubKeyTree/);
  assert.match(S, /CreateSubKey\('history\\'\+\[string\]\$r\.GetValue\('id'\)/);
  // L3: record-file owners are read on the open handle; at most 256 files.
  assert.match(H, /\$fs\.GetAccessControl\(\)\.GetOwner/);
  assert.match(H, /if\(\$n -ge 256\)\{ break \}/);
  // L4: the approval step runs with TEMP and TMP set to the caller's private folder.
  assert.match(platform.runWindowsApprovalStep.toString(), /TEMP: privateTemp, TMP: privateTemp/);
});

// ---------------------------------------------------------------- MR-230 N1-N6 (FABLE-CHECK-H2M3-01)
const RECDIR = 'C:\\ProgramData\\IronTrellis\\operator-records';
test('f24 MR-230 N1: a record folder not owned by Administrators or SYSTEM is untrusted, with an administrator step', async () => {
  for (const [owner, who] of [['||0', 'an account whose name could not be read'], [OTHER_SID + '|F24HOST\\other|0', 'F24HOST\\other']]) {
    const o = await rotate({...INJ, standIn: {approval: {records: [], folders: [{path: RECDIR, owner}]}}});
    blocked(o.error, 'HELPER_NOT_APPROVED', 'preparation');
    assert.ok(o.error.message.includes('The record folder was created by ' + who + ', who can change or delete these records, so they are not trusted.'), o.error.message);
    // MR-462 (c): the whole %ProgramData%\IronTrellis folder (the approval step makes the record folder only where it does not exist).
    assert.match(o.error.message, /An administrator can move the whole folder %ProgramData%\\IronTrellis aside; the next approval step creates it again\./);
    const d = await sc.doctor({...INJ, standIn: {approval: {records: [], folders: [{path: RECDIR, owner}]}}});
    const f = d.findings.find((x) => x.code === 'OPERATOR_RECORDS_FOLDER');
    assert.ok(f && /not trusted/.test(f.message) && /An administrator can move the whole folder %ProgramData%\\IronTrellis aside/.test(f.fix), JSON.stringify(d.findings));
  }
  const ok = await rotate({...INJ, standIn: {approval: {records: [], folders: [{path: RECDIR, owner: 'S-1-5-32-544|BUILTIN\\Administrators|0'}]}}});
  assert.doesNotMatch(ok.error.message, /record folder was created by/);
});

test('f24 MR-230 N2: the helper reads this account\'s own file first, outside the 256-file cap', () => {
  const H = platform.WINDOWS_ROTATION_HELPER_TEXT;
  const own = H.indexOf("$ow=Own ($rd+'\\'+$mine)"), list = H.indexOf('[IO.Directory]::GetFiles($rd');
  assert.ok(own > 0 && list > own, 'N2: own file read before the listing');
  assert.match(H, /if\(\$nm -ieq \$mine\)\{ continue \}\n     if\(\$n -ge 256\)\{ break \}/, 'N2: the own file is outside the cap');
});
test('f24 MR-230 N4: each record file\'s owner and reparse flag come from one handle opened with the reparse flag', () => {
  const H = platform.WINDOWS_ROTATION_HELPER_TEXT;
  // Open: CreateFileW with FILE_FLAG_OPEN_REPARSE_POINT (2097152); 131200 = READ_CONTROL | FILE_READ_ATTRIBUTES.
  assert.match(H, /function Own\(\$p\)\{\n \$h=Open \$p 131200\n/, 'N4: the file is opened with the helper\'s reparse-flag Open');
  assert.match(H, /\$i=Info \$h\n  if\(\$i -ne \$null\)\{ \$vi=\$i\[0\]\+'\|'\+\$i\[1\]\+'\|'\+\$i\[4\]; if\(\(\(\[int64\]\$i\[3\]\) -band 1024\) -ne 0\)\{ \$rp='1' \} \}/, 'N4: the reparse attribute and (MR-308 M3) the file identity are read on that handle');
  // MR-308 (audit M3): the owner line carries the identity of the same handle, and record-create reports the identity of the
  // handle that created the file, before closing it.
  assert.match(H, /return \(\$ow\.Value\+'\|'\+\(Nm \$ow\)\+'\|'\+\$rp\+'\|'\+\$vi\)/);
  assert.equal((H.match(/\n  Made \$h\n  \[void\]\$T::CloseHandle\(\$h\)|\n Made \$h\n \[void\]\$T::CloseHandle\(\$h\)/g) ?? []).length, 2, 'both creates report before closing');
  assert.doesNotMatch(H, /GetAttributes\(\$fi\)/, 'N4: no attribute read by path');
});
test('f24 MR-230 N6: a record folder the helper cannot list is reported with its own text and step, not the end of the read', async () => {
  const H = platform.WINDOWS_ROTATION_HELPER_TEXT;
  assert.match(H, /try\{ \$all=\[IO\.Directory\]::GetFiles\(\$rd,'\*\.jsonl'\) \}catch\{ L 'list' 'unlisted' '1' \}/, 'N6: the listing is in its own try');
  const o = await rotate({...INJ, standIn: {approval: {records: [], unlisted: true}}});
  blocked(o.error, 'HELPER_NOT_APPROVED', 'preparation');
  // MR-462 (c): the whole %ProgramData%\IronTrellis folder.
  assert.match(o.error.message, /This account could not list the record folder, so refusals on record there cannot be shown\. An administrator can move the whole folder %ProgramData%\\IronTrellis aside/);
  const d = await sc.doctor({...INJ, standIn: {approval: {records: [], unlisted: true}}});
  assert.ok(d.findings.some((x) => x.code === 'OPERATOR_RECORDS_UNLISTED'), JSON.stringify(d.findings));
});
test('f24 MR-230 N3: this account\'s own file owned by Administrators or SYSTEM is accepted', async () => {
  for (const owner of ['S-1-5-32-544|BUILTIN\\Administrators|0', 'S-1-5-18|NT AUTHORITY\\SYSTEM|0']) {
    const o = await rotate({...INJ, standIn: {approval: {records: [], files: [{name: SID + '.jsonl', owner}]}}, preset: 'plantRecordFile'});
    blocked(o.error, 'HELPER_NOT_APPROVED', 'preparation');
    assert.notEqual(o.plantedAfter, o.plantedBefore, 'the line is appended to the file made from an elevated terminal: ' + owner);
    assert.doesNotMatch(o.error.message, /could not be recorded/);
  }
  const other = await rotate({...INJ, standIn: {approval: {records: [], files: [{name: SID + '.jsonl', owner: OTHER_SID + '|F24HOST\\other|0'}]}}, preset: 'plantRecordFile'});
  assert.equal(other.plantedAfter, other.plantedBefore, 'another account\'s file is still never adopted');
});

test('f24 MR-230 N5: a standard writer never creates a folder; the file is created by the helper (CREATE_NEW, reparse flag)', async () => {
  // (a) no record folder: nothing creates one; the refusal says the line was not recorded.
  const a = await rotate({...INJ, standIn: {approval: 'none'}, noRecordsFolder: true});
  blocked(a.error, 'HELPER_NOT_APPROVED', 'preparation');
  assert.equal(fs.existsSync(a.recordsDir), false, 'no folder made by the writer');
  assert.match(a.error.message, /This refusal was not recorded: the operator-records folder does not exist yet\./);
  // (b) the file absent: the helper creates it, then the line is appended.
  const b = await rotate({...INJ, standIn: {approval: 'none'}});
  assert.equal(b.children['record-create'], 1, 'one create through the helper: ' + JSON.stringify(b.children));
  assert.equal(fs.readFileSync(path.join(b.recordsDir, SID + '.jsonl'), 'utf8').trim().split('\n').length, 1);
  // (c) a link planted at the name just before the create: the create fails and nothing is written through it.
  const target = path.join(os.tmpdir(), 'f24n5-target-' + process.pid);
  const c = await rotate({...INJ, standIn: {approval: 'none', onRecordCreate: (v) => fs.symlinkSync(target, v.IRX_RECORD)}});
  blocked(c.error, 'HELPER_NOT_APPROVED', 'preparation');
  assert.equal(fs.existsSync(target), false, 'nothing created through the planted link');
  assert.match(c.error.message, /could not be recorded/);
  // The helper's create: CREATE_NEW (1) with FILE_FLAG_OPEN_REPARSE_POINT | FILE_ATTRIBUTE_NORMAL (2097280), before the gate.
  const H = platform.WINDOWS_ROTATION_HELPER_TEXT;
  assert.match(H, /if\(\$mode -eq 'record-create'\)\{\n[\s\S]*?\$h=\$T::CreateFileW\(\$env:IRX_RECORD,128,7,\$sa,1,2097280,\[IntPtr\]::Zero\)/);
  assert.ok(H.indexOf("if($mode -eq 'record-create')") < H.indexOf('$g=Gate'));
  // MR-289 (F-T59R): a token whose default owner is its own user (not elevated) creates with the folder's inherited security
  // and no SD of its own (an explicit SD is refused, error 5, under the folder's inheritable OWNER RIGHTS entry); only an
  // elevated token, whose default owner is Administrators, gives the explicit SD naming the user as owner.
  const rc = H.slice(H.indexOf("if($mode -eq 'record-create')"), H.indexOf("if($mode -ne 'check'"));
  assert.match(rc, /if\(\$wi\.Owner -ne \$null -and \$wi\.Owner\.Value -eq \$u\)\{\n  \$h=\$T::CreateFileW\(\$env:IRX_RECORD,128,7,\[IntPtr\]::Zero,1,2097280,\[IntPtr\]::Zero\)/);
  assert.ok(rc.indexOf('[IntPtr]::Zero,1,2097280') < rc.indexOf('ConvertStringSecurityDescriptorToSecurityDescriptorW'), 'the inherited create comes before the explicit-SD create');
  assert.match(rc, /'O:'\+\$u\+'D:P\(A;;FA;;;SY\)\(A;;FA;;;BA\)\(A;;FR;;;BU\)\(A;;0x12019d;;;OW\)'/, 'the elevated path keeps the MR-283 SD');
});
// MR-404 (Astra final pass H2): a registry row read while the approval step rewrites it (old value names, new values) never counts.
const recFunctions = (H) => { const m = H.match(/function Snap\(\$s\)\{[\s\S]*?\nfunction Rec\(\$ak,\$name\)\{[\s\S]*?\n\}\n/); assert.ok(m, 'Snap, Same and Rec are in the helper'); return m[0]; };
test('MR-404 H2: the helper reads an approval row twice and takes it only when both reads agree (text)', () => {
  const R = recFunctions(platform.WINDOWS_ROTATION_HELPER_TEXT);
  assert.match(R, /\$a=Snap \$s; \$b=Snap \$s; if\(Same \$a \$b\)\{ return \$a \}/, 'two whole reads, compared');
  assert.match(R, /return 'unsettled'\n\}\n$/, 'no agreement: a string, which every caller refuses');
  assert.match(platform.WINDOWS_ROTATION_HELPER_TEXT, /if\(\$r -is \[string\]\)\{ L 'store' 'state' 'untrusted'/, 'approval mode reports any string row as an untrusted store');
});
test('MR-404 H2 (Windows): a torn read (old names, new values) is refused; a settled row is read whole', winOnly, () => {
  const fakes = `function Trusted($s){ return $true }
$script:n=0
$torn=[pscustomobject]@{}
$torn | Add-Member ScriptMethod GetValueNames { $script:n++; if($script:n % 2 -eq 1){ ,@('version','id','kind') } else { ,@('version','id','kind','request') } }
$torn | Add-Member ScriptMethod GetValue { param($v) @{version='1'; id='new'; kind='always'; request='r1'}[$v] }
$still=[pscustomobject]@{}
$still | Add-Member ScriptMethod GetValueNames { ,@('version','id','kind','request') }
$still | Add-Member ScriptMethod GetValue { param($v) @{version='1'; id='new'; kind='always'; request='r1'}[$v] }
$ak=[pscustomobject]@{ k=$null }
$ak | Add-Member ScriptMethod OpenSubKey { param($n) if($n -eq 'torn'){ $torn } else { $still } }
foreach($w in @('torn','still')){ $r=Rec $ak $w; if($r -is [string]){ [Console]::Out.WriteLine($w+' string '+$r) } else { [Console]::Out.WriteLine($w+' row '+((@($r.Keys) | Sort-Object) -join ',')) } }
`;
  const ps = path.join(SYS32, 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  // -EncodedCommand, not stdin: with '-Command -' powershell.exe reads like its prompt, and a multi-line function never runs
  // without a blank line after it.
  const runWith = (rec) => { const r = spawnSyncBounded(ps, ['-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(rec + fakes, 'utf16le').toString('base64')], {encoding: 'latin1', windowsHide: true, timeout: 60000});
    assert.equal(r.error, undefined, 'PowerShell started: ' + r.error); assert.equal(r.status, 0, 'PowerShell ran the script: ' + r.stderr); return r.stdout.trim().split(/\r?\n/); };
  const R = recFunctions(platform.WINDOWS_ROTATION_HELPER_TEXT).replace(/\\n/g, '\n');
  assert.deepEqual(runWith(R), ['torn string unsettled', 'still row id,kind,request,version']);
  // Contrast: the single read the helper had before (one pass over names, then values) takes the torn row as a direct grant.
  const single = R.replace(/ for\(\$i=0;[^\n]*\n return 'unsettled'/, ' return (Snap $s)');
  assert.notEqual(single, R, 'the contrast rewrite applied');
  assert.deepEqual(runWith(single), ['torn row id,kind,version', 'still row id,kind,request,version'], 'single read: the torn row loses its request id');
});
test('MR-404 H2 (writer): the approval step marks the row revoked before its first value write and clears the mark only after the id', () => {
  const S = platform.WINDOWS_APPROVAL_STEP_TEXT;
  const w = S.slice(S.lastIndexOf('if($ap -ne $null -and -not [IO.File]::Exists($ap)){ Q 37 }'));
  const mark = w.indexOf("$r.SetValue('tomb',[string]$now)"), first = w.indexOf('foreach($n in $v.Keys){'), id = w.indexOf("$r.SetValue('id',[string]$v['id'])"), clear = w.indexOf("if($n -match '^tomb'){ $r.DeleteValue($n) }");
  assert.ok(mark > 0 && first > mark, 'the tomb is set after the last argument-file check and before the first value write');
  assert.ok(id > first && clear > id, 'the id is written last but one, and the tomb is cleared after it');
  assert.ok(!/DeleteValue\(\$n\)/.test(w.slice(first, id).replace("if(-not $v.ContainsKey($n) -and $n -notmatch '^tomb'){ $r.DeleteValue($n) }", '')), 'nothing between removes the tomb');
});
// MR-360 (MR-230 N5): %ProgramData%\IronTrellis\operator-records is made only by the elevated approval step. Elevated half: the step
// makes both folders with 3B's owner and list. Standard half: no product path of a standard account makes them, and a folder a
// standard account made itself is named as untrusted. Both put the machine back as they found it.
test('f24 MR-230 N5 (elevated): approve-helper makes the record folders, owned by Administrators with exactly 3B\'s list', elevatedRun, async (t) => {
  const pd = path.join(process.env.ProgramData, 'IronTrellis'), rd = path.join(pd, 'operator-records');
  const {historyFile, scope} = await realHistory();
  machineGuard(t, [approvalKey(mySid(), scope)]); // first: it records whether the folder existed before the test
  // Astra final pass H3: the machine's folder is moved aside under a fixed name (a killed run's copy is put back first), and on the way
  // back the folder the step made is moved aside, never removed, unless it holds exactly what the step wrote (a record another
  // process wrote there during the test is kept, and named).
  const aside = pd + '.n5-aside';
  if (fs.existsSync(aside)) { assert.equal(fs.existsSync(pd), false, 'both ' + pd + ' and ' + aside + ' exist: an earlier run was stopped; put the right one back by hand'); fs.renameSync(aside, pd); }
  const tree = (d) => fs.existsSync(d) ? fs.readdirSync(d, {recursive: true}).sort().map((n) => { const s = fs.statSync(path.join(d, n)); return n + ':' + (s.isDirectory() ? 'dir' : s.size); }) : [];
  let afterStep;
  if (fs.existsSync(pd)) fs.renameSync(pd, aside);
  t.after(() => {
    if (fs.existsSync(pd)) {
      const made = pd + '.n5-made-' + process.pid; fs.renameSync(pd, made);
      if (afterStep !== undefined && JSON.stringify(tree(made)) === JSON.stringify(afterStep)) fs.rmSync(made, {recursive: true, force: true});
      else t.diagnostic('kept ' + made + ': it holds files written after the step (or the step did not finish)');
    }
    if (fs.existsSync(aside)) fs.renameSync(aside, pd);
  });
  assert.equal(fs.existsSync(pd), false, 'absent before the step');
  const a = wr.windowsApproveHelper(historyFile, {kind: 'always'});
  afterStep = tree(pd);
  assert.equal(a.ok, true, JSON.stringify(a));
  for (const [dir, sddl] of [[pd, RECORD_FOLDER_SDDL.it], [rd, RECORD_FOLDER_SDDL.rd]]) {
    const o = ownerAndAccess(dir, sddl);
    assert.ok(o.actual !== undefined && o.actual.startsWith('O:BA'), dir + ' is owned by Administrators: ' + o.actual);
    assert.equal(o.actual, o.expected, dir + ' has exactly the list of 3B');
  }
});
test('f24 MR-230 N5 (standard user): no product path makes the record folder; a folder this account made is named as untrusted', standardRun, async (t) => {
  const pd = path.join(process.env.ProgramData, 'IronTrellis'), rd = path.join(pd, 'operator-records');
  if (fs.existsSync(pd)) { t.skip('%ProgramData%\\IronTrellis exists already (made by an earlier pass or run); a standard account may not move it aside. The itrunner pass runs before W-CLI so that it is absent'); return; }
  const {historyFile} = await realHistory();
  t.after(() => fs.rmSync(pd, {recursive: true, force: true}));
  // Every standard path that writes a record: the helper status read, the briefing read (it would make the record file), the gate.
  wr.windowsHelperStatus(historyFile);
  wr.windowsBriefingRead(historyFile, true);
  await assert.rejects(wr.windowsRotationGate(historyFile, {noPrompt: true}), (e) => e.detail?.token === 'HELPER_NOT_APPROVED' && e.detail?.recordsFolderMissing === true, 'refused, saying the record folder does not exist yet');
  assert.equal(fs.existsSync(pd), false, 'no standard path made %ProgramData%\\IronTrellis');
  // A folder this account makes for itself (Windows lets a standard account create folders in ProgramData by default) is never
  // trusted: doctor names who made it. If this machine's ProgramData refuses the create, that is the other accepted outcome.
  let made = true;
  try { fs.mkdirSync(rd, {recursive: true}); } catch (e) { made = false; assert.ok(['EPERM', 'EACCES'].includes(e.code), 'refused by Windows: ' + e.code); }
  if (made) {
    const f = wr.windowsDoctorFindings(historyFile).find((x) => x.code === 'OPERATOR_RECORDS_FOLDER');
    assert.ok(f && f.level === 'WARN' && /was created by .+, who can change or delete these records, so they are not trusted/.test(f.message), 'doctor names the folder as untrusted: ' + JSON.stringify(f));
  }
});
test('f24 MR-230 N3, N5 (Windows): the owner of a file made from an elevated terminal, and the create through a planted link', founder('MR-230 probes: owner of an elevated-token file; CREATE_NEW with the reparse flag over a planted link'), () => {});

// MR-308 (audit M3): a record file's contents are attributed to its owner only through a handle with the identity the owner was
// read on. The name replaced by another file after the owner read: the reader skips it and the writer refuses to append.
test('MR-308 M3 (Windows): owner and contents come from the same file; a replaced name is skipped and not appended to', winOnly, async (t) => {
  const { readOperatorRecords, appendOperatorRecord } = await import('../src/windows-rotation.ts');
  const { setWindowsRotationSeamsForTests } = await import('#test-seams');
  const folder = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'it-m3-')));
  t.after(() => { setWindowsRotationSeamsForTests(undefined); fs.rmSync(folder, { recursive: true, force: true }); });
  setWindowsRotationSeamsForTests({ records: folder });
  const sid = 'S-1-5-21-1-2-3-1001', name = sid + '.jsonl', file = path.join(folder, name), scope = path.join(folder, 'history.jsonl');
  const line = (n) => JSON.stringify({ version: 'irontrellis-operator-record/1', id: String(n).padStart(32, '0'), kind: 'refused', at: new Date().toISOString(), scope: { path: scope }, body: { n } }) + '\n';
  fs.writeFileSync(file, line(1));
  const a = fs.statSync(file, { bigint: true });
  const factsA = { name, ownerSid: sid, ownerName: 'u', reparse: false, vol: a.dev.toString(), ino: a.ino.toString(), check: '0' };
  const read = (f) => ({ sid, name: 'u', machine: 'm', computer: 'c', folders: [], files: [f] });
  assert.deepEqual(readOperatorRecords(read(factsA), scope).lines.map((l) => l.line.body.n), [1], 'contrast: matching facts read the line');
  const other = path.join(folder, 'other.tmp');
  const otherText = line(2);
  fs.writeFileSync(other, otherText); fs.renameSync(other, file); // another file now holds the name
  // MR-351 row 12: the swap itself is proven before its consequences are read: another file id, and that file's bytes, at the name.
  const b = fs.statSync(file, { bigint: true });
  assert.notEqual(b.ino, a.ino, 'setup: the name now holds another file (another id)');
  assert.equal(fs.readFileSync(file, 'utf8'), otherText, 'setup: the name now holds the other file\'s bytes');
  assert.deepEqual(readOperatorRecords(read(factsA), scope).lines, [], 'the replaced name is not read under the earlier owner (its id differs)');
  const beforeAppend = fs.readFileSync(file);
  assert.equal(appendOperatorRecord(read(factsA), 'refused', { path: scope }, { n: 3 }), false, 'nor appended to');
  assert.deepEqual(fs.readFileSync(file), beforeAppend, 'the refused append wrote nothing into the file now at the name');
  const factsB = { ...factsA, vol: b.dev.toString(), ino: b.ino.toString() };
  assert.deepEqual(readOperatorRecords(read(factsB), scope).lines.map((l) => l.line.body.n), [2], 'contrast: the facts of the file now there read its line');
  // MR-351 row 12: each term of the reader's identity test alone, every other term matching (the contrast just above).
  assert.deepEqual(readOperatorRecords(read({ ...factsB, vol: String(b.dev + 1n) }), scope).lines, [], 'another volume serial alone: not read');
  assert.deepEqual(readOperatorRecords(read({ ...factsB, check: '3' }), scope).lines, [], 'an inexact id is never trusted');
  assert.deepEqual(readOperatorRecords(read({ ...factsB, reparse: true }), scope).lines, [], 'a link is never read');
  assert.deepEqual(readOperatorRecords({ ...read(factsB), files: [] }, scope).lines, [], 'no facts for the file: not read');
  assert.equal(appendOperatorRecord(read(factsB), 'refused', { path: scope }, { n: 4 }), true, 'contrast: facts of the file now there allow the append');
  assert.equal(fs.readFileSync(file, 'utf8').split('\n').filter(Boolean).length, 2, 'the allowed append added one line to the file now at the name');
});

// MR-308 (audit H1, design A): a file another program puts at the history's name while the helper works (after its identity check)
// is never discarded under a clean result: the guard makes that replacement fail, so the other file survives and the publication
// replaces only the checked history. Red before the guard: the planted file replaced the history and the rename discarded it.
test('MR-308 H1 (Windows): an outside replacement during the check fails against the guard; nothing of it is discarded', winOnly, async () => {
  // MR-337: the worker reads the planted file and the mutant's recorded outcome before its cleanup (before, the test looked in a
  // folder the worker had already removed, and the plant could never land: H1's Windows test was vacuous since MR-308).
  const p = work({}, 'plant-in-guard');
  // MR-351 row 01: the sharing result was captured in the publish child itself, before the worker's cleanup.
  assert.equal(typeof p.plant?.outcome, 'string', 'the plant ran in the publish child and recorded its outcome: ' + JSON.stringify(p.plant));
  assert.equal(p.plant.outcome, 'refused-sharing', 'the outside replacement failed against the guard with a sharing violation: ' + JSON.stringify(p.plant));
  assert.equal(p.plant?.planted, 'planted', 'the outside file was not consumed: it is still at its own name');
  // MR-351 row 01: the terminal contract of the guarded run: the rotation returned, without a fence, and the name holds exactly the
  // sealed publication (the checked history replaced by the armed copy), never the outside file's bytes.
  published(p);
  assert.equal(p.ok, true, 'the rotation returned');
  assert.notEqual(p.history.sha, sha(Buffer.from('planted')), 'the history is not the outside file');
  // Contrast: the guard opened with delete sharing: the outside replacement lands, and the publication then discards it.
  const n = work({}, 'plant-in-guard,no-guard');
  assert.equal(n.plant?.outcome, 'replaced', 'no-guard: the outside replacement landed: ' + JSON.stringify(n.plant));
  assert.equal(n.plant?.planted, undefined, 'no-guard: the outside file is gone from its own name (consumed)');
  // MR-351 row 01: and the defect is silent: the same clean result (returned, no fence, the sealed publication at the name), so only
  // the guard tells the two runs apart.
  published(n);
  assert.ok(!n.listing.some((f) => f.endsWith('.planted')), 'no-guard: nothing of the outside file is left beside the history: ' + n.listing);
});

// ---------------------------------------------------------------- MR-351 closure g1 (WINONLY-COVERAGE rows 11, 12, 21, 23, 25, 27)
// Each test below names its row. A part that needs the real helper or a Windows account runs on Windows only and skips elsewhere
// with that reason; the other parts run on every host through the seams (the stand-in child, the record folder) or, for the record
// reader's Windows rule, with process.platform reading win32 for one synchronous call (as platform.test.mjs does).

/** A record folder of its own at its final path (the writer's link test compares final paths), the seams pointing at it, and the
 * closed reasons the writer gives for each line it refuses. */
function recordFolder(t, prefix) {
  const folder = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  const refused = [];
  setWindowsRotationSeamsForTests({records: folder, onRecordRefused: (kind, reason) => { refused.push(reason); }});
  t.after(() => { setWindowsRotationSeamsForTests(undefined); fs.rmSync(folder, {recursive: true, force: true}); });
  return {folder, refused};
}
const recLine = (scope, n) => JSON.stringify({version: 'irontrellis-operator-record/1', id: String(n).padStart(32, '0'), kind: 'refused', at: '2026-12-01T00:00:00.000Z', scope: {path: scope}, body: {n}}) + '\n';
/** A record file's facts as the helper's Own() reports them (owner, reparse flag, and the identity of the handle: here Node's). */
const factsOf = (name, file, extra = {}) => { const s = fs.statSync(file, {bigint: true}); return {name, ownerSid: SID, ownerName: 'F24HOST\\op', reparse: false, vol: s.dev.toString(), ino: s.ino.toString(), check: '0', ...extra}; };
const readFor = (files) => ({sid: SID, name: 'F24HOST\\op', machine: MACHINE, computer: COMPUTER, folders: [], files});
/** Runs fn with the record writer's append open of 'file' intercepted once: beforeOpen runs just before the open (a change across
 * it), and devShift makes the opened handle report another volume. Returns whether each happened, so no case passes on a missed setup. */
function aroundOpen(file, {beforeOpen, devShift = 0n}, fn) {
  const realOpen = fs.openSync, realFstat = fs.fstatSync;
  let fdOf, opened = false, shifted = false;
  fs.openSync = (p, flags, ...rest) => {
    const mine = !opened && String(p) === file && typeof flags === 'number' && (flags & fs.constants.O_APPEND) !== 0;
    if (mine) { opened = true; beforeOpen?.(); }
    const fd = realOpen(p, flags, ...rest);
    if (mine) fdOf = fd;
    return fd;
  };
  fs.fstatSync = (fd, options) => {
    const s = realFstat(fd, options);
    if (fdOf === undefined || fd !== fdOf || devShift === 0n || shifted) return s;
    shifted = true;
    const fake = Object.assign(Object.create(Object.getPrototypeOf(s)), s);
    fake.dev = typeof s.dev === 'bigint' ? s.dev + devShift : s.dev + Number(devShift);
    return fake;
  };
  syncBuiltinESMExports();
  try { return {result: fn(), opened, shifted}; } finally { fs.openSync = realOpen; fs.fstatSync = realFstat; syncBuiltinESMExports(); }
}

test('f24 MR-351 row 11: the record writer refuses a file changed across its own open (another file at the name; another volume at the handle), each comparison alone', (t) => {
  const {folder, refused} = recordFolder(t, 'f24r11-');
  const name = SID + '.jsonl', file = path.join(folder, name), scope = path.join(folder, 'history.jsonl');
  fs.writeFileSync(file, recLine(scope, 1));
  // Contrast: the same file through the open: the line is appended.
  assert.equal(wr.appendOperatorRecord(readFor([factsOf(name, file)]), 'refused', {path: scope}, {n: 2}), true, 'contrast: the file is the same across the open: appended (' + refused + ')');
  assert.equal(fs.readFileSync(file, 'utf8').split('\n').filter(Boolean).length, 2, 'contrast: one line was appended');
  assert.deepEqual(refused, [], 'contrast: nothing refused');
  // (a) Another file put at the name after the writer's checks and before its open. The facts given are those of that other file,
  // so on Windows the facts comparison (IDENTITY_UNPROVEN) passes, and only the open's own comparison of the file id can refuse.
  const repl = path.join(folder, 'replacement.tmp');
  fs.writeFileSync(repl, recLine(scope, 9));
  const replBytes = fs.readFileSync(repl), origBytes = fs.readFileSync(file), replFacts = factsOf(name, repl);
  const swap = aroundOpen(file, {beforeOpen: () => { fs.renameSync(file, file + '.aside'); fs.renameSync(repl, file); }},
    () => wr.appendOperatorRecord(readFor([replFacts]), 'refused', {path: scope}, {n: 3}));
  assert.equal(swap.opened, true, 'setup: the writer opened the record file, and the swap ran just before');
  assert.equal(fs.statSync(file, {bigint: true}).ino.toString(), replFacts.ino, 'setup: the other file holds the name');
  assert.equal(swap.result, false, 'the line is not written into the file swapped in across the open');
  assert.deepEqual(fs.readFileSync(file), replBytes, 'the file now at the name is unchanged');
  assert.deepEqual(fs.readFileSync(file + '.aside'), origBytes, 'the file that was there is unchanged');
  assert.deepEqual(refused, ['CHANGED_AT_OPEN'], 'refused at the open');
  // (b) The same file, its opened handle reporting another volume (the facts name that volume, so again only the open's own
  // comparison, of the volume, can refuse).
  refused.length = 0;
  const now = fs.readFileSync(file), s = fs.statSync(file, {bigint: true});
  const vol = aroundOpen(file, {devShift: 1n}, () => wr.appendOperatorRecord(readFor([factsOf(name, file, {vol: (s.dev + 1n).toString()})]), 'refused', {path: scope}, {n: 4}));
  assert.equal(vol.opened && vol.shifted, true, 'setup: the opened handle reported the other volume');
  assert.equal(vol.result, false, 'the line is not written through a handle on another volume');
  assert.deepEqual(fs.readFileSync(file), now, 'the file is unchanged');
  assert.deepEqual(refused, ['CHANGED_AT_OPEN'], 'refused at the open');
});

test('f24 MR-351 row 11 (Windows): the write handle must match the helper\'s facts in each field (exactness, volume serial, file id)', winOnly, (t) => {
  const {folder, refused} = recordFolder(t, 'f24r11w-');
  const name = SID + '.jsonl', file = path.join(folder, name), scope = path.join(folder, 'history.jsonl');
  fs.writeFileSync(file, recLine(scope, 1));
  const exact = factsOf(name, file);
  for (const [what, facts] of [['an inexact id (check 3)', {...exact, check: '3'}], ['another volume serial', {...exact, vol: String(BigInt(exact.vol) + 1n)}], ['another file id', {...exact, ino: String(BigInt(exact.ino) + 1n)}]]) {
    refused.length = 0;
    const bytes = fs.readFileSync(file);
    assert.equal(wr.appendOperatorRecord(readFor([facts]), 'refused', {path: scope}, {n: 2}), false, what + ': not appended');
    assert.deepEqual(fs.readFileSync(file), bytes, what + ': the file is unchanged');
    assert.deepEqual(refused, ['IDENTITY_UNPROVEN'], what + ': refused at the handle');
  }
  refused.length = 0;
  assert.equal(wr.appendOperatorRecord(readFor([exact]), 'refused', {path: scope}, {n: 3}), true, 'contrast: the exact facts of this file: appended (' + refused + ')');
  assert.equal(fs.readFileSync(file, 'utf8').split('\n').filter(Boolean).length, 2, 'contrast: one line was appended');
});

/** Runs fn with process.platform reading win32 (the product's windowsFileRules() switch), for one synchronous call. */
function asWin32(fn) {
  const d = Object.getOwnPropertyDescriptor(process, 'platform');
  Object.defineProperty(process, 'platform', {...d, value: 'win32'});
  try { return fn(); } finally { Object.defineProperty(process, 'platform', d); }
}
test('f24 MR-351 row 12: the record reader attributes a file only through facts of that very handle, each term alone (the Windows rule, on for the call)', (t) => {
  const {folder} = recordFolder(t, 'f24r12-');
  const name = SID + '.jsonl', file = path.join(folder, name), scope = path.join(folder, 'history.jsonl');
  fs.writeFileSync(file, recLine(scope, 1));
  const exact = factsOf(name, file);
  const read = (files) => asWin32(() => wr.readOperatorRecords(readFor(files), scope).lines.map((l) => l.line.body.n));
  assert.deepEqual(read([exact]), [1], 'contrast: the facts of this file read its line');
  assert.deepEqual(read([{...exact, vol: String(BigInt(exact.vol) + 1n)}]), [], 'another volume serial alone: not read');
  assert.deepEqual(read([{...exact, ino: String(BigInt(exact.ino) + 1n)}]), [], 'another file id alone: not read');
  assert.deepEqual(read([{...exact, check: '3'}]), [], 'an inexact id alone: not read');
  assert.deepEqual(read([{...exact, reparse: true}]), [], 'a link alone: not read');
  assert.deepEqual(read([]), [], 'no facts for the file: not read');
  // Another file at the name: the earlier facts no longer read it; the facts of the file now there do.
  const other = path.join(folder, 'other.tmp');
  fs.writeFileSync(other, recLine(scope, 2)); fs.renameSync(other, file);
  assert.notEqual(fs.statSync(file, {bigint: true}).ino.toString(), exact.ino, 'setup: another file holds the name');
  assert.deepEqual(read([exact]), [], 'the replaced name is not read under the earlier facts');
  assert.deepEqual(read([factsOf(name, file)]), [2], 'contrast: the facts of the file now there read its line');
});

test('f24 MR-351 row 21: a failure after the rename (class 27, the creation-time restore; the flush) is the fence with the evidence kept, never success, and no used line', async () => {
  const fenced = (o, what) => {
    assert.ok(o.error !== undefined, what + ': not reported as published');
    assert.equal(o.fence, true, what + ': the fence stays: ' + JSON.stringify(o.error));
    assert.ok(!o.recordKinds.includes('used'), what + ': no used line: ' + o.recordKinds);
  };
  const r = await rotate({...INJ, standIn: {publish: [{rename: true, status: 2700006}]}});
  fenced(r, 'renamed, then class 27');
  assert.ok((r.error.reason === 'ROTATION_FILE_CHANGED' && r.error.mayHaveCommitted === true) || r.error.reason === 'ROTATION_BATCH_INCOMPLETE', 'renamed, then class 27: may have committed: ' + JSON.stringify(r.error));
  assert.equal(r.history.ino, r.sealed.inode, 'renamed, then class 27: the name holds the complete file (kept as evidence)');
  // Class 27 decides whatever the names show (MR-308, REVIEW-01 finding 4).
  const n = await rotate({...INJ, standIn: {publish: [{status: 2700006}]}});
  fenced(n, 'class 27, the names not replaced');
  assert.equal(n.history.ino, n.base.ino, 'class 27, the names not replaced: the history is still the original');
  const f = await rotate({...INJ, preset: 'fsyncFail'});
  assert.equal(f.flushFailed, true, 'setup: the flush of the history\'s descriptor after the publish child failed');
  fenced(f, 'renamed, then the flush failed');
  assert.equal(f.history.ino, f.flushTarget, 'the flush failure: the name holds the armed copy (kept as evidence)');
  // Contrast: the same rotation with nothing failing after the rename: published, with its used line.
  const ok = await rotate({...INJ});
  published(ok);
  assert.ok(ok.recordKinds.includes('used'), 'contrast: the used line: ' + ok.recordKinds);
});

test('f24 MR-351 row 21 (Windows): the real helper renames and its creation-time restore then fails natively: class 27, read back; a failed flush after a real rename is the fence', winOnly, async () => {
  const o = await sc.helperPublishSetCreFails();
  assert.equal(o.plain.status, 0, 'contrast: the same publish run with its handle kept ends 0: ' + JSON.stringify(o.plain));
  assert.equal(o.plain.historyIsArmed && !o.plain.armedThere, true, 'contrast: the armed copy replaced the history: ' + JSON.stringify(o.plain));
  assert.equal(Math.floor(o.status / 100000), 27, 'the restore failed after the rename: class 27 (Windows error ' + (o.status % 100000) + '): ' + JSON.stringify(o));
  assert.equal(o.historyIsArmed, true, 'read back: the history name holds the armed copy (the rename happened)');
  assert.equal(o.armedThere, false, 'read back: the armed name is gone');
  const f = await rotate({preset: 'fsyncFail'});
  assert.equal(f.flushFailed, true, 'setup: the flush after the real rename failed');
  assert.ok(f.error !== undefined, 'not reported as published');
  assert.equal(f.fence, true, 'the fence stays: ' + JSON.stringify(f.error));
  assert.equal(f.history.ino, f.flushTarget, 'read back: the name holds the armed copy');
  assert.ok(!f.recordKinds.includes('used'), 'no used line: ' + f.recordKinds);
});

test('f24 MR-351 row 23: the approval read is bounded at 256 KiB; a read ended at its time limit is unavailable, never the AppLocker refusal', async () => {
  const LIMIT = 256 * 1024;
  const at = await rotate({...INJ, standIn: {approval: {records: [{}], padTo: LIMIT}}});
  published(at);
  const over = await rotate({...INJ, standIn: {approval: {records: [{}], padTo: LIMIT + 1}}});
  // MR-395 (F3, an expectation flip recorded in CLOSURE.md): an oversized note is a failed read: HELPER_APPROVAL_UNAVAILABLE, not EPERM.
  blocked(over.error, 'HELPER_APPROVAL_UNAVAILABLE', 'preparation', 'a note one byte over the bound');
  assert.equal((over.children.check ?? 0) + (over.children.publish ?? 0), 0, 'no check or publish child after the refused read: ' + JSON.stringify(over.children));
  assert.equal(over.statements, 0, 'no witness statement');
  unchanged(over);
  const late = await rotate({...INJ, standIn: {approval: {exitStatus: {error: 'ETIMEDOUT', signal: 'SIGTERM'}}}});
  blocked(late.error, 'HELPER_APPROVAL_UNAVAILABLE', 'preparation', 'a read ended at its time limit');
  assert.equal(late.statements, 0, 'no witness statement');
  const unstarted = await rotate({...INJ, standIn: {approval: {exitStatus: {error: 'ENOENT'}}}});
  blocked(unstarted.error, 'EPERM', 'preparation', 'contrast: a read that could not start');
});

test('f24 MR-351 row 23 (Windows): the real approval read past its byte bound and past its time limit; the real helper ends an unknown mode with class 24', winOnly, async () => {
  const big = work({}, 'approval-note-oversize');
  blocked(big.error, 'HELPER_APPROVAL_UNAVAILABLE', 'preparation', 'approval-note-oversize: the real note is over the bound');
  assert.equal(big.statements, 0, 'no witness statement');
  unchanged(big);
  const slow = work({}, 'approval-sleeps');
  blocked(slow.error, 'HELPER_APPROVAL_UNAVAILABLE', 'preparation', 'approval-sleeps: the real read was ended at its time limit');
  assert.ok(slow.ms >= platform.WINDOWS_HELPER_TIMEOUT_MS, 'the read ran to its limit: ' + slow.ms + ' ms');
  assert.equal(slow.statements, 0, 'no witness statement');
  const temp = sc.tmp('f24m-'), probe = path.join(sc.tmp('f24m-'), 'history.jsonl');
  fs.writeFileSync(probe, 'x\n');
  for (const mode of ['bogus', 'checks']) assert.equal(platform.runWindowsHelper(platform.WINDOWS_ROTATION_HELPER_TEXT, {IRX_MODE: mode}, temp).status, 2400000, 'mode ' + mode + ': class 24, before the gate');
  assert.equal(platform.runWindowsHelper(platform.WINDOWS_ROTATION_HELPER_TEXT, {IRX_MODE: 'approval', IRX_SCOPE: probe, IRX_SCOPE_OPEN: path.toNamespacedPath(probe), IRX_HELPER_SHA: wr.WINDOWS_ROTATION_HELPER_SHA256}, temp).status, 0, 'contrast: the approval mode ends 0');
});

test('f24 MR-351 row 25: the live rotation binds the approval and its children to the full 64-bit volume serial the approval read reports', async () => {
  const fromHex = (h) => Buffer.from(h ?? '', 'hex').toString('utf8');
  // The id lines: on Windows the real helper's (the B2 read of this history); elsewhere a serial whose high 32 bits are not 0.
  const idOf = (values) => {
    if (!WIN) { const s = fs.statSync(values.IRX_SCOPE, {bigint: true}); return {check: '0', vol64: '4294967297', tagged: '0', vol: s.dev.toString(), ino: s.ino.toString()}; }
    const id = {};
    for (const l of realIdLines(values).split('\n')) { const [tag, k, v] = l.split(' '); if (tag === 'id' && k !== undefined) id[fromHex(k)] = fromHex(v); }
    return id;
  };
  const twin = (v) => (BigInt(v) ^ (1n << 32n)).toString();
  let reported;
  const facts = (bind) => (values) => {
    const id = idOf(values);
    reported = id.vol64;
    return {records: [record(values, {vol64: bind(id.vol64), dir: fs.statSync(path.dirname(values.IRX_SCOPE), {bigint: true}).ino.toString()})], id};
  };
  const ok = await rotate({...INJ, standIn: {approval: facts((v) => v)}, onChild: (mode, values, out) => { if (mode === 'check' || mode === 'publish') (out.vol64s ??= []).push(values.IRX_VOL64); }});
  published(ok);
  assert.ok(/^[0-9]+$/.test(reported ?? '') && twin(reported) !== reported, 'setup: the read reported a serial: ' + reported);
  assert.ok(ok.vol64s?.length >= 2 && ok.vol64s.every((v) => v === reported), 'every check and publish child is given the full serial the read reported (' + reported + '): ' + JSON.stringify(ok.vol64s));
  const low = await rotate({...INJ, standIn: {approval: facts(twin)}});
  blocked(low.error, 'HELPER_NOT_APPROVED', 'preparation', 'an approval bound to a serial equal in its low 32 bits only');
  assert.equal((low.children.check ?? 0) + (low.children.publish ?? 0), 0, 'no check or publish child: ' + JSON.stringify(low.children));
  assert.equal(low.statements, 0, 'no witness statement');
});

test('f24 MR-351 row 25 (Windows): the real helper refuses a volume serial equal to the history\'s in its low 32 bits only, at the check and at the armed copy, and accepts the full one', winOnly, async () => {
  const o = await sc.helperVol64();
  assert.equal(o.low32Equal, true, 'setup: the twin serial differs from the real one and shares its low 32 bits: ' + JSON.stringify(o));
  assert.equal(o.checkTwin, 2500000, 'check: the twin serial is a changed history (class 25)');
  assert.equal(o.checkEmpty, 2500000, 'check: no serial is a changed history (class 25)');
  assert.equal(o.publishTwin, 2100000, 'publish: the armed copy\'s serial differs (class 21), before anything is replaced');
  assert.deepEqual(o.afterTwin, {historyOriginal: true, historyIsArmed: false, armedThere: true}, 'nothing was replaced under the twin serial');
  assert.equal(o.checkTrue, 0, 'contrast: the full serial passes the check');
  assert.equal(o.publishTrue, 0, 'contrast: and the publication');
  assert.deepEqual(o.afterTrue, {historyOriginal: false, historyIsArmed: true, armedThere: false}, 'contrast: the armed copy replaced the history');
});

test('f24 MR-351 row 27: the record reader reads at most 256 record files, the first 256 by name, each through its own facts', (t) => {
  const {folder} = recordFolder(t, 'f24r27-');
  const scope = path.join(folder, 'history.jsonl');
  const names = [], files = [];
  for (let i = 0; i < 300; i += 1) {
    const name = 'S-1-5-21-7-7-7-' + (1000 + i) + '.jsonl';
    fs.writeFileSync(path.join(folder, name), recLine(scope, i));
    names.push(name); files.push(factsOf(name, path.join(folder, name), {ownerSid: name.slice(0, -'.jsonl'.length)}));
  }
  assert.equal(fs.readdirSync(folder).filter((n) => n.endsWith('.jsonl')).length, 300, 'setup: 300 record files');
  const first = [...names].sort().slice(0, 256);
  const read = wr.readOperatorRecords(readFor(files), scope).lines;
  assert.equal(read.length, 256, 'one line from each of 256 files: ' + read.length);
  assert.deepEqual([...new Set(read.map((l) => l.file))].sort(), first, 'the first 256 by name');
  // Contrast: below the cap every file is read.
  for (const n of [...names].sort().slice(255)) fs.rmSync(path.join(folder, n));
  assert.equal(wr.readOperatorRecords(readFor(files), scope).lines.length, 255, 'contrast: 255 files, all read');
});

test('f24 MR-351 row 27: the gate\'s refusal carries the record folder\'s maker when it is not Administrators or SYSTEM, and a listing the helper could not make (injected read)', async () => {
  const other = await rotate({...INJ, standIn: {approval: {records: [], folders: [{path: RECDIR, owner: OTHER_SID + '|F24HOST\\other|0'}]}}});
  blocked(other.error, 'HELPER_NOT_APPROVED', 'preparation', 'a folder made by another account');
  assert.equal(other.error.detail?.folderCreatedBy, 'F24HOST\\other', 'the refusal names the folder\'s maker: ' + JSON.stringify(other.error.detail));
  const admin = await rotate({...INJ, standIn: {approval: {records: [], folders: [{path: RECDIR, owner: 'S-1-5-32-544|BUILTIN\\Administrators|0'}]}}});
  blocked(admin.error, 'HELPER_NOT_APPROVED', 'preparation', 'contrast: a folder owned by Administrators');
  assert.equal(admin.error.detail?.folderCreatedBy, undefined, 'contrast: no maker named: ' + JSON.stringify(admin.error.detail));
  const unlisted = await rotate({...INJ, standIn: {approval: {records: [], unlisted: true}}});
  blocked(unlisted.error, 'HELPER_NOT_APPROVED', 'preparation', 'a folder the helper could not list');
  assert.equal(unlisted.error.detail?.recordsUnlisted, true, 'the refusal says the folder could not be listed: ' + JSON.stringify(unlisted.error.detail));
  assert.equal(admin.error.detail?.recordsUnlisted, undefined, 'contrast: a listed folder is not reported unlisted');
});

test('f24 MR-351 row 27 (Windows, standard token): a record folder this account made: its maker named, at most 256 other files read, a denied listing reported, the machine put back', standardRun, async (t) => {
  const pd = path.join(process.env.ProgramData, 'IronTrellis'), rd = path.join(pd, 'operator-records');
  if (fs.existsSync(pd)) { t.skip('%ProgramData%\\IronTrellis exists already (made by an earlier pass or run); a standard account may not move it aside. The itrunner pass runs before W-CLI so that it is absent'); return; }
  const {historyFile} = await realHistory();
  const me = mySid(), icacls = path.join(SYS32, 'icacls.exe');
  t.after(() => { cp.spawnSync(icacls, [rd, '/remove:d', '*' + me], {encoding: 'latin1'}); fs.rmSync(pd, {recursive: true, force: true}); });
  try { fs.mkdirSync(rd, {recursive: true}); } catch (e) { assert.ok(['EPERM', 'EACCES'].includes(e.code), 'refused by Windows: ' + e.code); t.skip('this machine refuses a standard account a folder in ProgramData (' + e.code + '): nothing to read'); return; }
  const gate = async () => { let caught; try { await wr.windowsRotationGate(historyFile, {noPrompt: true}); } catch (e) { caught = e; } assert.equal(caught?.detail?.token, 'HELPER_NOT_APPROVED', 'the gate refused: ' + caught?.message); return caught.detail; };
  // (1) The folder's maker (this account, not Administrators or SYSTEM) is named; the records are untrusted.
  const g = await gate();
  assert.ok(typeof g.folderCreatedBy === 'string' && g.folderCreatedBy !== '' && !/Administrators|SYSTEM/.test(g.folderCreatedBy), 'the folder is named as made by this account: ' + JSON.stringify(g.folderCreatedBy));
  assert.equal(g.recordsUnlisted, undefined, 'contrast: the folder can be listed');
  // (2) 300 other accounts' files: the helper reads this account's own file and at most 256 others.
  const mine = me + '.jsonl';
  for (let i = 0; i < 300; i += 1) fs.writeFileSync(path.join(rd, 'S-1-5-21-7-7-7-' + (1000 + i) + '.jsonl'), '');
  assert.equal(fs.readdirSync(rd).filter((n) => n.endsWith('.jsonl') && n !== mine).length, 300, 'setup: 300 other files on disk');
  const listed = wr.windowsBriefingRead(historyFile, false).read;
  assert.equal(listed.unlisted, false, 'the folder was listed');
  assert.equal(listed.files.filter((f) => f.name.toLowerCase() !== mine.toLowerCase()).length, 256, 'at most 256 other files are read: ' + listed.files.length);
  // (3) Listing denied to this account: the read says so, and so does the gate's refusal.
  assert.equal(cp.spawnSync(icacls, [rd, '/deny', '*' + me + ':(RD)'], {encoding: 'latin1'}).status, 0, 'setup: icacls denied the listing');
  assert.throws(() => fs.readdirSync(rd), (e) => ['EPERM', 'EACCES'].includes(e.code), 'setup: this account cannot list the folder');
  assert.equal(wr.windowsBriefingRead(historyFile, false).read.unlisted, true, 'the helper reports the folder unlisted');
  assert.equal((await gate()).recordsUnlisted, true, 'the refusal says the folder could not be listed');
  // (4) The machine put back.
  assert.equal(cp.spawnSync(icacls, [rd, '/remove:d', '*' + me], {encoding: 'latin1'}).status, 0, 'cleanup: the denial removed');
  fs.rmSync(pd, {recursive: true, force: true});
  assert.equal(fs.existsSync(pd), false, 'cleanup: %ProgramData%\\IronTrellis is gone');
});
