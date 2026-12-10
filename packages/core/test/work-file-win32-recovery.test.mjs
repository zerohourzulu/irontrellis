// f21 (SPEC-F21-02 section 4): the recovery pass on Windows, test file B. Each test is named by its number in section 8.
// Residue is planted with the id of a process that has exited (checked: ESRCH); one work-file open then runs the pass in a
// worker. Every "left untouched" entry has a removable twin beside it, removed in the same pass. Contrasts: source mutants
// (support/win32-mutants.mjs) and the base head 591acc71 (IT_F21_BASE), each shown to fail on a file or a folder.
import assert from 'node:assert/strict';
import cp from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import test, {after} from 'node:test';
import {BASE, deadPid, icacls, listing, mkroot, mySid, runWorker, sys32, winName, winOnly, worker} from './support/win32-work.mjs';

const id = (p) => { const s = fs.lstatSync(p, {bigint: true}); return [String(s.dev), String(s.ino), String(s.size), String(s.nlink)].join(':'); };
const exists = (p) => fs.existsSync(p) || (() => { try { fs.lstatSync(p); return true; } catch { return false; } })();
let six = 0;
const next6 = () => 'Zz' + String(++six).padStart(4, '0');
function run(dir, contents = {}) {
  fs.mkdirSync(dir, {recursive: true});
  for (const [name, value] of Object.entries(contents)) fs.writeFileSync(path.join(dir, name), value);
  return dir;
}
// MR-453 item 5: every helper child of this file is tracked and killed after the file, whatever failed. A fixture that threw
// after it had started one left it running, and that kept the test process alive past its timeout (f21 test 36 as itrunner).
const helpers = new Set();
const track = (child) => { helpers.add(child); child.once('exit', () => helpers.delete(child)); return child; };
const killAll = (children) => { for (const c of children) { try { c.kill(); } catch { /* already gone */ } } };
after(() => killAll(helpers));
/** The longest a holder child may take to open its file (MR-453 item 5: the wait for it is bounded). */
const HOLD_READY_MS = 30000;
/** Holds a file open in a child process until it is killed (Node opens with full sharing). */
function holdOpen(file) {
  const ready = file + '.held';
  const child = track(cp.spawn(process.execPath, ['-e', "const fs=require('fs');fs.openSync(process.argv[1],'r');fs.writeFileSync(process.argv[2],'');setInterval(()=>{},1000)", file, ready], {stdio: 'ignore'}));
  const end = Date.now() + HOLD_READY_MS;
  while (!fs.existsSync(ready)) {
    if (Date.now() > end) { child.kill(); throw new Error('fixture: the holder child did not open ' + file + ' within ' + HOLD_READY_MS + ' ms'); }
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
  }
  fs.unlinkSync(ready);
  return child;
}
const sleeper = () => track(cp.spawn(process.execPath, ['-e', 'setInterval(()=>{},1000)'], {stdio: 'ignore'}));
/** lstat, or the error it threw (MR-453: a junction this account cannot follow may not even lstat: UNKNOWN as itrunner). */
const lstatOrError = (p) => { try { return {stat: fs.lstatSync(p)}; } catch (error) { return {error}; } };
/** true when this account can list the folder behind a junction, else the error's code (the premise of the standard-user arms). */
const follows = (p) => { try { fs.readdirSync(p); return true; } catch (error) { return error?.code ?? String(error); } };
const volumeOf = (drive) => { const v = cp.spawnSync(sys32('mountvol.exe'), [drive, '/L'], {encoding: 'utf8'}).stdout.trim(); return /^\\\\\?\\Volume\{[0-9a-f-]+\}\\$/i.test(v) ? v : undefined; };

test('f21 test 15: the next pass removes what a dead run left', winOnly, (t) => {
  const plant = () => {
    const dead = deadPid(), temp = mkroot('t15t'), caller = mkroot('t15c');
    for (const kind of ['W', 'E', 'I', 'F']) fs.mkdirSync(path.join(temp, winName(kind, dead, next6())));
    run(path.join(temp, winName('W', dead, next6()), winName('R', dead, next6())));
    run(path.join(temp, winName('E', dead, next6()), winName('R', dead, next6())), {body: ''});
    run(path.join(caller, winName('R', dead, next6())));
    run(path.join(caller, winName('R', dead, next6())), {body: ''});
    return {temp, caller};
  };
  const a = plant();
  assert.equal(listing(a.temp).length, 9);
  const o1 = runWorker('pass', {temp: a.temp});
  const o2 = runWorker('pass', {parent: a.caller});
  assert.equal(o1.error, undefined, JSON.stringify(o1.error)); assert.equal(o1.read, 'fresh');
  assert.equal(o2.error, undefined, JSON.stringify(o2.error)); assert.equal(o2.read, 'fresh');
  assert.deepEqual(listing(a.temp), [], 'every dead parent shape is gone');
  assert.deepEqual(listing(a.caller), [], 'the direct runs in a caller\'s parent are gone');
  // Contrast: namespace() without the win32 line: nothing is removed.
  const m = plant();
  runWorker('pass', {temp: m.temp}, {mutant: 'namespace-no-win'});
  assert.equal(listing(m.temp).length, 9, 'mutant: the residue stays');
  if (BASE) {
    const b = plant();
    const ob = runWorker('pass', {temp: b.temp}, {repo: BASE});
    assert.deepEqual(ob.error?.detail, {reason: 'WORK_SPACE_UNAVAILABLE', token: 'OTHER'}, 'base: the open refuses before the pass');
    assert.equal(listing(b.temp).length, 9, 'base 591acc71: nothing is removed');
  } else t.diagnostic('base contrast not run: IT_F21_BASE is not set');
});

/** Test 16's fixture in a caller's parent: the entries that must stay, and one removable twin. */
function plant16() {
  const dead = deadPid(), root = mkroot('t16'), outside = mkroot('t16o'), keep = {}, children = [];
  const add = (label, p) => { keep[label] = p; };
  try {
  for (const [label, name] of [['five random characters', 'W' + dead.toString(36) + '-winAb12C'], ['prefix X', 'X' + dead.toString(36) + '-winAb12Cd'],
    ['tag -unknown', 'W' + dead.toString(36) + '-unknownAb12Cd'], ['tag -mac', 'W' + dead.toString(36) + '-macAb12Cd'], ['an old long prefix', 'mem01-spill-parent-win-' + dead + '-Ab12Cd']]) {
    fs.mkdirSync(path.join(root, name)); add('(a) ' + label, path.join(root, name));
  }
  run(path.join(outside, 'target'), {body: ''});
  const junction = path.join(root, winName('R', dead, next6()));
  fs.symlinkSync(path.join(outside, 'target'), junction, 'junction');
  add('(b) a junction named like a dead run', junction); add('(b) the outside body', path.join(outside, 'target', 'body'));
  const c = run(path.join(root, winName('R', dead, next6())));
  fs.mkdirSync(path.join(outside, 'c-target'));
  fs.symlinkSync(path.join(outside, 'c-target'), path.join(c, 'body'), 'junction');
  add('(c) a dead run whose body is a junction', path.join(c, 'body'));
  add('(d) body and one more entry', path.join(run(path.join(root, winName('R', dead, next6())), {body: '', x: ''}), 'body'));
  add('(d) only BODY2', path.join(run(path.join(root, winName('R', dead, next6())), {BODY2: ''}), 'BODY2'));
  add('(d) body and acl', path.join(run(path.join(root, winName('R', dead, next6())), {body: '', acl: ''}), 'body'));
  const e = run(path.join(root, winName('R', dead, next6())), {body: ''});
  fs.linkSync(path.join(e, 'body'), path.join(outside, 'second-link'));
  add('(e) a body with a second hard link', path.join(e, 'body')); add('(e) the second link', path.join(outside, 'second-link'));
  add('(f) a body holding one byte', path.join(run(path.join(root, winName('R', dead, next6())), {body: 'B'}), 'body'));
  const live = sleeper(); children.push(live);
  for (const [label, pid] of [['this process', process.pid], ['a live child', live.pid], ['process id 4', 4]]) add('(g) ' + label, run(path.join(root, winName('R', pid, next6()))));
  const h = run(path.join(root, winName('R', dead, next6())), {body: ''});
  children.push(holdOpen(path.join(h, 'body')));
  add('(h) a body a live process holds open', path.join(h, 'body'));
  const above = run(path.join(path.dirname(root), winName('R', dead, next6())));
  add('(i) one level outside the root', above);
  add('(i) inside an unrelated subfolder', run(path.join(root, 'unrelated', winName('R', dead, next6()))));
  const twin = run(path.join(root, winName('R', dead, next6())), {body: ''});
  // MR-453 item 5: whether this account can follow the junction (b) it made (an administrator can; the standard user itrunner
  // cannot: Windows refuses, Node reports UNKNOWN). The (b) contrast needs it; the premise is asserted either way.
  return {root, outside, keep, twin, above, children, followsB: follows(junction)};
  } catch (error) { killAll(children); throw error; }
}
test('f21 test 16: the pass leaves every entry it must not touch', winOnly, (t) => {
  const f = plant16();
  try {
    const before = Object.fromEntries(Object.entries(f.keep).map(([k, p]) => [k, id(p)]));
    const o = runWorker('pass', {parent: f.root});
    assert.equal(o.error, undefined, JSON.stringify(o.error));
    for (const [k, p] of Object.entries(f.keep)) assert.equal(exists(p) ? id(p) : 'GONE', before[k], k + ' keeps its device, file id, size and link count');
    assert.equal(exists(f.twin), false, 'the removable twin is gone');
  } finally { killAll(f.children); fs.rmSync(f.above, {recursive: true, force: true}); }
  // Contrasts, each failing on its entry.
  const cases = [
    ['pass-no-folder-checks', '(b) the outside body'], ['pass-no-size', '(f) a body holding one byte'],
    ['pass-no-links', '(e) a body with a second hard link'], ['pass-no-liveness', '(g) a live child'], ['pass-no-exlock', '(h) a body a live process holds open'],
  ];
  for (const [mutant, label] of cases) {
    const m = plant16();
    try {
      if (mutant === 'pass-no-folder-checks' && m.followsB !== true) {
        // MR-453 item 5, standard-user arm: Windows does not let this account follow the junction it made, so even the pass
        // without its folder checks cannot be led through it. The premise is asserted (the junction cannot be listed), the mutant
        // is run, and its outcome here is that the body stays because Windows refused; the contrast itself (the body gone) is
        // shown where the junction can be followed: the administrator's run of this file.
        assert.throws(() => fs.readdirSync(m.keep['(b) a junction named like a dead run']), (e) => e?.code === m.followsB, 'premise: this account cannot follow the junction');
        runWorker('pass', {parent: m.root}, {mutant});
        assert.equal(exists(m.keep[label]), true, 'mutant ' + mutant + ' as this account: ' + label + ' stays, because Windows did not follow the junction');
        t.diagnostic('(b) contrast shown where the junction can be followed (administrator run); this account cannot follow it (' + m.followsB + ')');
        continue;
      }
      runWorker('pass', {parent: m.root}, {mutant});
      assert.equal(exists(m.keep[label]), false, 'mutant ' + mutant + ': ' + label + ' is gone');
    } finally { killAll(m.children); fs.rmSync(m.above, {recursive: true, force: true}); }
  }
});

test('f21 test 17 (MR-212 M4): the pass spends its 64 on work-shaped names, and reads at most 4,096 names in all', winOnly, () => {
  // 70 names of the work shapes for a live process (E sorts before W), then a dead parent: the 64 run out in front of it.
  const live = sleeper();
  try {
    const plant = (shaped) => {
      const dead = deadPid(), temp = mkroot('t17');
      for (let i = 0; i < shaped; i++) fs.mkdirSync(path.join(temp, winName('E', live.pid, 'Ab' + String(i).padStart(4, '0'))));
      const dir = path.join(temp, winName('W', dead, next6()));
      fs.mkdirSync(dir);
      return {temp, dir};
    };
    const a = plant(70);
    const o = runWorker('pass', {temp: a.temp, countReads: true});
    assert.equal(o.error, undefined);
    assert.equal(o.reads, 64, 'names read');
    assert.equal(fs.existsSync(a.dir), true, 'the dead parent after 70 work-shaped names survives one pass');
    const b = plant(60);
    runWorker('pass', {temp: b.temp, countReads: true});
    assert.equal(fs.existsSync(b.dir), false, 'with 60 work-shaped names in front it is removed');
    // Names inside parents and runs draw on the same 64: 61 in front, then a dead parent holding a run holding a body.
    const dead = deadPid(), c = mkroot('t17c');
    for (let i = 0; i < 61; i++) fs.mkdirSync(path.join(c, winName('E', live.pid, 'Ab' + String(i).padStart(4, '0'))));
    const deep = path.join(c, winName('W', dead, next6()));
    run(path.join(deep, winName('R', dead, next6())), {body: ''});
    const oc = runWorker('pass', {temp: c, countReads: true});
    assert.equal(oc.reads, 64);
    assert.equal(fs.existsSync(deep), true, 'the inner names used the last of the budget');
    // The cap on names read: 4,100 plain names in front of a dead parent; the pass stops after 4,096 names and leaves it.
    const deadD = deadPid(), d = mkroot('t17d');
    for (let i = 0; i < 4100; i++) fs.writeFileSync(path.join(d, 'a' + String(i).padStart(5, '0')), '');
    const far = path.join(d, winName('W', deadD, next6()));
    fs.mkdirSync(far);
    const od = runWorker('pass', {temp: d, countReads: true});
    assert.equal(od.error, undefined);
    // 4,096 names checked, and one more read that only shows a name is left (MR-218 item 1: then the stop is reported).
    assert.equal(od.reads, 4097, 'names read in all: 4,096 checked and one that shows more are left');
    // A later pass reads the same first 4,096 names and stops at the same place: the dead parent stays until names in front of
    // it go; the command reports the stop and that next step (MR-218 item 1, test "f21 MR-218" below).
    assert.equal(fs.existsSync(far), true, 'past the cap the dead parent is left');
    // Contrast: the work-shaped budget raised to 128. In the 70-name case the dead parent is removed.
    const m = plant(70);
    runWorker('pass', {temp: m.temp}, {mutant: 'pass-budget-128'});
    assert.equal(fs.existsSync(m.dir), false, 'mutant: removed');
  } finally { live.kill(); }
});

test('f21 MR-212 M4: the pass finds its own leftovers behind 200 earlier names', winOnly, () => {
  const plant = () => {
    const dead = deadPid(), temp = mkroot('m4');
    for (let i = 0; i < 200; i++) fs.writeFileSync(path.join(temp, 'a' + String(i).padStart(4, '0')), '');
    const dir = path.join(temp, winName('W', dead, next6()));
    run(path.join(dir, winName('R', dead, next6())), {body: ''});
    return {temp, dir};
  };
  const a = plant();
  const o = runWorker('pass', {temp: a.temp, countReads: true});
  assert.equal(o.error, undefined, JSON.stringify(o.error));
  assert.equal(fs.existsSync(a.dir), false, 'the dead run behind 200 earlier names is removed (names read: ' + o.reads + ')');
  assert.equal(listing(a.temp).length, 200, 'the 200 other names are left');
});

// MR-218 item 1: a pass that stops at its 4,096-name cap with names left unchecked hands its folder to the command (which
// reports it); a pass that read every name, even exactly 4,096, hands none. Contrast: 2c9f14e7..33cbef0a stop silently.
test('f21 MR-218: a pass that stops at its name cap reports the folder; one that read every name reports none', winOnly, () => {
  const plant = (names) => {
    const dead = deadPid(), d = mkroot('m218');
    for (let i = 0; i < names; i++) fs.writeFileSync(path.join(d, 'a' + String(i).padStart(5, '0')), '');
    return {d, dead};
  };
  const a = plant(4100);
  const far = path.join(a.d, winName('W', a.dead, next6()));
  fs.mkdirSync(far);
  const o = runWorker('pass', {temp: a.d, countReads: true, stops: true});
  assert.equal(o.error, undefined, JSON.stringify(o.error));
  assert.equal(fs.existsSync(far), true, 'guard: the cap was reached (the dead parent behind 4,100 names is still there)');
  assert.deepEqual((Array.isArray(o.stops) ? o.stops : [o.stops]).map((p) => String(p).toLowerCase()), [a.d.toLowerCase()], 'the stop is reported with its folder: ' + JSON.stringify(o.stops));
  // Exactly 4,096 names: every name was read, nothing is left unchecked, so nothing is reported.
  const b = plant(4096);
  const ob = runWorker('pass', {temp: b.d, countReads: true, stops: true});
  assert.equal(ob.reads, 4096, 'guard: 4,096 names read');
  assert.deepEqual(ob.stops, [], 'no stop is reported when no name was left');
});

// MR-212 L1: the final path is asked again right before each removal. After the pass's first look, Windows reports the dead
// run somewhere else (a swap its lstat cannot see): the run and its body are left; the twin beside it is removed.
test('f21 L1 (MR-212): a run that Windows reports elsewhere after the first look is left', winOnly, () => {
  const dead = deadPid(), root = mkroot('l1');
  const flipped = run(path.join(root, winName('R', dead, next6())), {body: ''});
  const twin = run(path.join(root, winName('R', dead, next6())), {body: ''});
  const o = runWorker('pass', {parent: root, finalPathFlip: flipped});
  assert.equal(o.error, undefined, JSON.stringify(o.error));
  assert.equal(fs.existsSync(twin), false, 'guard: the twin is removed');
  assert.equal(fs.existsSync(path.join(flipped, 'body')), true, 'the body of the run reported elsewhere is left');
  assert.ok(o.flipped >= 1, 'the final path was asked again after the first look: ' + JSON.stringify(o));
});

test('f21 test 18: an entry this account may not delete is left alone, and the pass does not fail (the stand-in for a file of another user)', winOnly, () => {
  const me = mySid();
  const plant = () => {
    const dead = deadPid(), root = mkroot('t18');
    const denied = run(path.join(root, winName('R', dead, next6())), {body: ''}), body = path.join(denied, 'body');
    const twin = run(path.join(root, winName('R', dead, next6())), {body: ''});
    icacls([body, '/deny', '*' + me + ':(W,D)']);
    icacls([denied, '/deny', '*' + me + ':(DC)']);
    // Guard (probe P4): a direct open for writing and a direct unlink both fail EPERM.
    assert.throws(() => fs.openSync(body, 'r+'), {code: 'EPERM'});
    assert.throws(() => fs.unlinkSync(body), {code: 'EPERM'});
    return {root, denied, body, twin, lift() { icacls([body, '/remove:d', '*' + me]); icacls([denied, '/remove:d', '*' + me]); }};
  };
  const f = plant();
  try {
    const before = [id(f.denied), id(f.body)];
    const o = runWorker('pass', {parent: f.root});
    assert.equal(o.error, undefined, 'the work-file open succeeds ' + JSON.stringify(o.error));
    assert.deepEqual([id(f.denied), id(f.body)], before, 'the run and the body keep their identity');
    assert.equal(fs.existsSync(f.twin), false, 'the twin without the denial is removed');
  } finally { f.lift(); }
  // Contrast: the pass rethrows EPERM. The work-file open fails.
  const m = plant();
  try {
    const om = runWorker('pass', {parent: m.root}, {mutant: 'pass-rethrow-eperm'});
    assert.ok(om.error !== undefined, 'mutant: the open fails');
  } finally { m.lift(); }
});

test('f21 test 19: two passes at once, and a pass beside a live creator, lose nothing', winOnly, async () => {
  const plant = () => {
    const dead = deadPid(), temp = mkroot('t19');
    for (let i = 0; i < 15; i++) run(path.join(temp, winName('W', dead, next6()), winName('R', dead, next6())), {body: ''});
    return temp;
  };
  const together = async (temp, mutant) => {
    const startAt = Date.now() + 1500;
    const env = {...process.env};
    delete env.NODE_TEST_CONTEXT;
    if (mutant) env.IT_F21_MUTANT = mutant; else delete env.IT_F21_MUTANT;
    const one = () => new Promise((resolve) => {
      const c = cp.spawn(process.execPath, ['--conditions=irontrellis-test', worker, 'pass', JSON.stringify({temp, startAt})], {env, stdio: ['ignore', 'pipe', 'pipe']});
      let out = ''; c.stdout.on('data', (d) => { out += d; }); c.on('close', () => resolve(JSON.parse(out.trim().split('\n').at(-1))));
    });
    return Promise.all([one(), one()]);
  };
  const temp = plant();
  const [a, b] = await together(temp);
  assert.equal(a.error, undefined, JSON.stringify(a.error)); assert.equal(b.error, undefined, JSON.stringify(b.error));
  assert.equal(a.read, 'fresh'); assert.equal(b.read, 'fresh');
  assert.deepEqual(listing(temp), [], 'the residue is gone');
  // (ii) a creator paused at its unlink hook, while a second process runs a full pass and finishes its own work file.
  const temp2 = mkroot('t19b'), gate = path.join(mkroot('t19g'), 'creator');
  const env = {...process.env}; delete env.NODE_TEST_CONTEXT; delete env.IT_F21_MUTANT;
  const creator = cp.spawn(process.execPath, ['--conditions=irontrellis-test', worker, 'pass', JSON.stringify({temp: temp2, pauseAtUnlink: gate})], {env, stdio: ['ignore', 'pipe', 'pipe']});
  let cout = ''; creator.stdout.on('data', (d) => { cout += d; });
  while (!fs.existsSync(gate + '.reached')) await new Promise((r) => setTimeout(r, 20));
  const body = listing(temp2).find((n) => n.endsWith('body'));
  const before = id(path.join(temp2, body));
  const second = runWorker('pass', {temp: temp2});
  assert.equal(second.error, undefined);
  assert.equal(id(path.join(temp2, body)), before, 'the creator\'s body keeps its file id');
  fs.writeFileSync(gate + '.go', '');
  await new Promise((r) => creator.on('close', r));
  const c = JSON.parse(cout.trim().split('\n').at(-1));
  assert.equal(c.error, undefined, 'the creator finishes'); assert.equal(c.read, 'fresh');
  assert.deepEqual(listing(temp2), []);
  // Contrast: the pass rethrows EBUSY and ENOENT. One of two processes racing over the same residue fails (tried up to 8 times).
  let failed = false;
  for (let i = 0; i < 8 && !failed; i++) {
    const [x, y] = await together(plant(), 'pass-rethrow-busy-enoent');
    failed = x.error !== undefined || y.error !== undefined;
  }
  assert.equal(failed, true, 'mutant: one of the two processes failed');
});

test('f21 test 35: the pass checks the file it claimed before it removes it', winOnly, () => {
  const plant = (kind) => {
    const dead = deadPid(), root = mkroot('t35'), dir = run(path.join(root, winName('R', dead, next6())), {body: ''});
    const scratch = mkroot('t35s');
    return {root, dir, swap: {body: path.join(dir, 'body'), away: path.join(scratch, 'away'), other: path.join(scratch, 'other'), with: kind}};
  };
  const a = plant('byte');
  const o = runWorker('pass', {parent: a.root, swap: a.swap});
  assert.equal(o.swapped, true, 'the swap happened after the first look');
  assert.equal(fs.readFileSync(a.swap.body, 'latin1'), 'X', 'the 1-byte file is still there with its byte');
  const b = plant('link');
  const ob = runWorker('pass', {parent: b.root, swap: b.swap});
  assert.equal(ob.swapped, true);
  assert.ok(fs.existsSync(b.swap.body) && fs.existsSync(b.swap.other), 'left, both names present');
  // Contrast: the check after the claim removed (and the second look, which would stop it first): the 1-byte file is deleted.
  const m = plant('byte');
  const om = runWorker('pass', {parent: m.root, swap: m.swap}, {mutant: 'pass-no-claim-check'});
  assert.equal(om.swapped, true);
  assert.equal(fs.existsSync(m.swap.body), false, 'mutant: the 1-byte file is gone');
});

test('f21 test 36: the pass removes a leftover ACL note, and is not led away by a hidden link', winOnly, (t) => {
  const volume = volumeOf('C:\\');
  const plant = () => {
    const dead = deadPid(), root = mkroot('t36'), outside = mkroot('t36o'), children = [], keep = {}, gone = {}, keepNames = {};
    let hiddenBlocked;
    try {
    gone['a dead run holding only acl'] = run(path.join(root, winName('R', dead, next6())), {acl: 'x'.repeat(252)});
    gone['a dead parent holding only acl'] = run(path.join(root, winName('W', dead, next6())), {acl: 'x'.repeat(252)});
    keep['an acl of 4,097 bytes'] = path.join(run(path.join(root, winName('R', dead, next6())), {acl: 'x'.repeat(4097)}), 'acl');
    const linked = run(path.join(root, winName('R', dead, next6())), {acl: 'x'});
    fs.linkSync(path.join(linked, 'acl'), path.join(outside, 'acl-link'));
    keep['an acl with a second hard link'] = path.join(linked, 'acl');
    const held = run(path.join(root, winName('R', dead, next6())), {acl: 'x'});
    children.push(holdOpen(path.join(held, 'acl')));
    keep['an acl a live process holds'] = path.join(held, 'acl');
    let hidden;
    if (volume && outside.toUpperCase().startsWith('C:\\')) {
      const target = run(path.join(outside, 'hidden-target'), {body: ''});
      hidden = path.join(root, winName('R', dead, next6()));
      const mk = cp.spawnSync('cmd.exe', ['/d', '/c', 'mklink', '/J', hidden, volume + target.slice(3) + '\\'], {encoding: 'utf8'});
      const seen = mk.status === 0 ? lstatOrError(hidden) : undefined;
      if (seen?.error !== undefined) {
        // MR-453 item 5, standard-user arm: this account cannot even lstat the junction it made (itrunner: UNKNOWN; Windows does
        // not follow it for this account). It is named like a dead run and must stay: it is kept by its name in the listing.
        hiddenBlocked = seen.error.code ?? String(seen.error);
        assert.throws(() => fs.readdirSync(hidden), (e) => e?.code === hiddenBlocked, 'premise: this account cannot follow the hidden junction either (the same error as its lstat)');
        keepNames['a hidden junction named like a dead run'] = hidden; keep['the hidden junction target\'s body'] = path.join(target, 'body');
      } else if (seen !== undefined && !seen.stat.isSymbolicLink()) { keep['a hidden junction named like a dead run'] = hidden; keep['the hidden junction target\'s body'] = path.join(target, 'body'); }
      else { t.diagnostic('hidden-link fixture not made: ' + mk.stdout + mk.stderr + ' lstat link=' + (seen?.stat?.isSymbolicLink() ?? false)); hidden = undefined; }
    }
    return {root, keep, keepNames, gone, children, hiddenBlocked, hidden};
    } catch (error) { killAll(children); throw error; }
  };
  // P10 (Windows Node 22, itrunner): the shared temp cleanup could not remove the hidden junction (EPERM), a junction this account
  // cannot even lstat. The test removes its own junction with rmdir, which removes the link and never its target, and checks it is
  // gone. (Hypothesis, not established: Node 22's rmSync cannot unlink such a junction where Node 24's can.)
  const dropHidden = (p) => {
    if (p?.hidden === undefined || !fs.readdirSync(path.dirname(p.hidden)).includes(path.basename(p.hidden))) return;
    const r = cp.spawnSync('cmd.exe', ['/d', '/c', 'rmdir', p.hidden], {encoding: 'utf8'});
    assert.equal(r.status, 0, 'rmdir removed the hidden junction: ' + r.stdout + r.stderr);
    assert.equal(fs.readdirSync(path.dirname(p.hidden)).includes(path.basename(p.hidden)), false, 'the hidden junction is gone (its target is not touched)');
  };
  const f = plant();
  try {
    const before = Object.fromEntries(Object.entries(f.keep).map(([k, p]) => [k, id(p)]));
    const o = runWorker('pass', {parent: f.root});
    assert.equal(o.error, undefined, JSON.stringify(o.error));
    for (const [k, p] of Object.entries(f.gone)) assert.equal(fs.existsSync(p), false, k + ' is removed with its folder');
    for (const [k, p] of Object.entries(f.keep)) assert.equal(exists(p) ? id(p) : 'GONE', before[k], k + ' is left');
    for (const [k, p] of Object.entries(f.keepNames)) assert.ok(fs.readdirSync(path.dirname(p)).includes(path.basename(p)), k + ' is left (by name: this account cannot lstat it)');
  } finally { killAll(f.children); dropHidden(f); }
  // Contrasts: the size rule for acl dropped; the final-path test dropped.
  const m1 = plant();
  try { runWorker('pass', {parent: m1.root}, {mutant: 'pass-no-size'}); assert.equal(fs.existsSync(m1.keep['an acl of 4,097 bytes']), false, 'mutant: the 4,097-byte note is gone'); }
  finally { killAll(m1.children); dropHidden(m1); }
  const m2 = plant();
  try {
    if (m2.keep['the hidden junction target\'s body'] && m2.hiddenBlocked === undefined) {
      runWorker('pass', {parent: m2.root}, {mutant: 'pass-no-final-path'});
      assert.equal(fs.existsSync(m2.keep['the hidden junction target\'s body']), false, 'mutant: the target\'s body is gone');
    } else if (m2.hiddenBlocked !== undefined) {
      // MR-453 item 5, standard-user arm: Windows does not follow the hidden junction for this account, so the pass without its
      // final-path test cannot be led through it either. The mutant is run and the target's body stays; the contrast itself (the
      // body gone) is shown where the junction can be followed: the administrator's run of this file.
      runWorker('pass', {parent: m2.root}, {mutant: 'pass-no-final-path'});
      assert.equal(fs.existsSync(m2.keep['the hidden junction target\'s body']), true, 'mutant as this account: the target\'s body stays, because Windows did not follow the junction');
      t.diagnostic('pass-no-final-path contrast shown where the junction can be followed (administrator run); this account cannot (' + m2.hiddenBlocked + ')');
    }
  } finally { killAll(m2.children); dropHidden(m2); }
});
