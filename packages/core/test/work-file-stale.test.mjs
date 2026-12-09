import assert from 'node:assert/strict';
import cp, { spawnSync } from 'node:child_process';
import { spawnSyncBounded } from './support/bounded-child.mjs'; // MR-475 addendum: bounded, the hang named
import { withHooks } from './support/work-file-claim-probe.mjs';
import fs from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { WorkFile } from '../src/s1/work-file.ts';
import { recoverWorkFiles, workPass, newRun, newWorkParent, releaseWorkParent } from '../src/s1/work-file-recovery.ts';
import { InspectMetadataWork } from '../src/inspect-metadata-work.ts';
import { OwnerMemoryLedger } from '../src/owner-memory-ledger.ts';
import { CompactRecordStore } from '../src/s1/compact-record-store.ts';
import { tracked } from './support/tmp.mjs';

// MR-17 / Builder probe-wff: on this fixture f2 stages one replacement anchor snapshot. f2's line is found in the module's
// text, not in openHeldHistoryFacts.toString(): f1 (FIX-MEMCAPS-01) moved that function's body into openHeld, behind
// withNativeOwner.
const h10SpillsToHead15 = 51;
const heldFactsModule = fs.readFileSync(new URL('../dist/history-facts-held-owner.js', import.meta.url), 'utf8');
const f2ReplacementAnchorSpill = /\breplacement\s*=\s*snapshotAnchorChunks\(/.test(heldFactsModule) ? 1 : 0;
// MR-145 (f20, the D7 reversal for library owners): the public adapter's default ledger is stage-3A, so its facts owner
// runs the held event backing (no event spool) and the stage-3A resident tier: 3 work-file spills to head 15, recorded at
// f20 on VM 5 and the Mac. Before f20 the option-off owner spilled h10SpillsToHead15 + f2ReplacementAnchorSpill (52). The kill and
// reopen rows below still find a spill to kill (the first one) and the path-length rows still bound every body path.
const optionOffSpillsToHead15 = h10SpillsToHead15 + f2ReplacementAnchorSpill;
const spillsToHead15 = 3;
assert.ok(spillsToHead15 < optionOffSpillsToHead15);

const posix = { skip: !['darwin','linux'].includes(process.platform) };
const temporary = () => tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'stale-work-')));
const list = dir => fs.readdirSync(dir).sort();
const worker = fileURLToPath(new URL('./support/work-file-spill.mjs', import.meta.url));
function child(root, mode, layout = 'explicit') {
  const p = spawnSyncBounded(process.execPath, [worker, mode, layout, root], {
    env: {...process.env, TMPDIR:root}, encoding:'utf8', timeout:60000
  });
  if (mode === 'kill') assert.equal(p.signal, 'SIGKILL', p.stderr);
  else assert.equal(p.status, 0, p.stderr);
  return p;
}
function spill(root) {
  const work = new WorkFile({tempParent:root});
  try { const bytes = Buffer.from('fresh'); work.append(bytes); assert.deepEqual(work.read(0,bytes.length),bytes); }
  finally { work.close(); }
}
function seed(root) {
  const {pid} = child(root, 'kill');
  const [name] = list(root);
  const dir = path.join(root,name), body = path.join(dir,'body');
  const stat = fs.lstatSync(body);
  assert.ok(stat.isFile() && stat.size === 0 && stat.nlink === 1);
  return {dir, body, pid, prefix:name.slice(0,-6)};
}
function body(dir, text = '', name = 'body') {
  fs.mkdirSync(dir, {mode:0o700});
  const leaf = path.join(dir,name);
  fs.writeFileSync(leaf,text,{mode:0o600});
  return leaf;
}

function runFacts(root, mode) {
  const script = fileURLToPath(new URL('./support/work-file-facts.mjs', import.meta.url));
  return spawnSyncBounded(process.execPath, [script, mode], {
    env:{...process.env, TMPDIR:root}, encoding:'utf8', timeout:60000
  });
}
function checkFactsReopen(root) {
  const killed = runFacts(root, 'kill');
  assert.equal(killed.signal, 'SIGKILL', killed.stderr);
  const [parent] = list(root), [runName] = list(path.join(root, parent));
  const firstBody = path.join(root, parent, runName, 'body'), first = fs.lstatSync(firstBody);
  assert.ok(first.isFile() && first.size === 0 && first.nlink === 1);

  const legacy = fs.mkdtempSync(path.join(root, 'irontrellis-facts-'));
  const historicalBody = body(path.join(legacy, runName)), before = fs.lstatSync(historicalBody, {bigint:true});
  const next = runFacts(root, 'next');
  assert.equal(next.status, 0, next.stderr);
  const {position, spills} = JSON.parse(next.stdout);
  assert.equal(position, 15);
  assert.equal(spills, spillsToHead15);
  assert.deepEqual(list(root), [path.basename(legacy)], 'reopening left the killed facts run');
  const after = fs.lstatSync(historicalBody, {bigint:true});
  assert.deepEqual([after.dev, after.ino, after.size, after.nlink], [before.dev, before.ino, before.size, before.nlink]);
  console.log(JSON.stringify({position, spills, killedBodyRemoved:!fs.existsSync(firstBody), legacyInode:String(after.ino)}));
}

test('public openHistoryFacts reopens a killed spill and preserves a PID-less facts parent', posix, () => {
  checkFactsReopen(temporary());
});

for (const length of [920, 949, 954]) {
  test('public openHistoryFacts matches H10 at a ' + length + '-byte TMPDIR', posix, () => {
    // r9e N6: rooted at TMPDIR (os.tmpdir()), as the other tests are; the loop below builds the exact byte length from any root.
    let root = tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'facts-path-')));
    while (Buffer.byteLength(root) + 201 < length) {
      root = path.join(root, 'a'.repeat(200));
      fs.mkdirSync(root, {mode:0o700});
    }
    root = path.join(root, 'b'.repeat(length - Buffer.byteLength(root) - 1));
    fs.mkdirSync(root, {mode:0o700});
    assert.equal(Buffer.byteLength(root), length);
    const next = runFacts(root, 'next');
    assert.equal(next.status, 0, next.stderr);
    const {position, spills, maxBodyBytes} = JSON.parse(next.stdout);
    assert.deepEqual([position, spills], [15, spillsToHead15]);
    assert.deepEqual(list(root), []);
    assert.ok(maxBodyBytes <= length + 55, `body path used ${maxBodyBytes} bytes`);
    console.log(JSON.stringify({rootBytes:length, position, spills, maxBodyBytes}));
    checkFactsReopen(root);
  });
}

// Exercise the same directory constructors as WorkFile with the widest PID,
// on both supported scopes and with procfs unavailable.
test('spill paths stay within H10 component lengths at the maximum PID', posix, () => {
  const root = temporary(), before = process.env.TMPDIR;
  const originalPid = process.pid, originalPlatform = process.platform;
  const boot = path.join(root, 'boot');
  fs.writeFileSync(boot, 'ffffffff-ffff-ffff-ffff-ffffffffffff');
  const open = fs.openSync, stat = fs.statSync;
  fs.openSync = (p, ...args) => open(p === '/proc/sys/kernel/random/boot_id' ? boot : p, ...args);
  fs.statSync = (p, ...args) => p === '/proc/self/ns/pid' ? {dev:2n**64n-1n, ino:2n**64n-1n} : stat(p, ...args);
  syncBuiltinESMExports();
  try {
    process.env.TMPDIR = root;
    Object.defineProperty(process, 'pid', {value:0x7fffffff});
    for (const platform of ['darwin', 'linux', 'freebsd']) {
      Object.defineProperty(process, 'platform', {value:platform});
      for (const [kind, h10] of Object.entries({
        facts:'irontrellis-facts-', work:'mem01-record-parent-', entity:'irontrellis-entity-', inspect:'mem01-inspect-parent-'
      })) {
        const parent = newWorkParent(kind);
        const run = newRun(parent);
        try {
          assert.ok(Buffer.byteLength(path.basename(parent)) <= h10.length + 6, parent);
          assert.ok(Buffer.byteLength(path.basename(run)) <= 'mem01-record-work-'.length + 6, run);
          for (const leaf of ['body','c/b']) {
            assert.ok(Buffer.byteLength(path.join(run,leaf)) <= Buffer.byteLength(root) + 55);
          }
        } finally { releaseWorkParent(parent); fs.rmdirSync(run); fs.rmdirSync(parent); }
      }
    }
  } finally {
    Object.defineProperty(process, 'platform', {value:originalPlatform});
    Object.defineProperty(process, 'pid', {value:originalPid});
    if (before === undefined) delete process.env.TMPDIR; else process.env.TMPDIR = before;
    fs.openSync = open; fs.statSync = stat; syncBuiltinESMExports();
  }
});

function restrictedSpill(root, permissions) {
  return spawnSyncBounded(process.execPath, ['--permission', ...permissions, worker, 'next', 'explicit', root], {
    env:{...process.env, TMPDIR:root, NODE_DISABLE_COMPILE_CACHE:'1'}, encoding:'utf8', timeout:60000
  });
}
test('optional discovery under restricted filesystem reads permits an ordinary spill', posix, () => {
  const root = temporary(), checkout = fileURLToPath(new URL('../../../', import.meta.url));
  const reads = ['--allow-fs-read=' + checkout, '--allow-fs-read=' + root];
  const permitted = restrictedSpill(root, [...reads, '--allow-fs-write=' + root]);
  assert.equal(permitted.status, 0, permitted.stderr);
  assert.match(permitted.stdout, /spill completed/);
  const denied = restrictedSpill(root, reads);
  assert.equal(denied.status, 1, denied.stderr);
  assert.match(denied.stderr, /WORK_SPACE_UNAVAILABLE/);
  assert.match(denied.stderr, /FileSystemWrite/);
  assert.deepEqual(list(root), []);
});

test('denying the optional collector preserves the dead inode and permits the next spill', posix, () => {
  const root = temporary(), dead = seed(root), before = fs.lstatSync(dead.body, {bigint:true});
  const next = restrictedSpill(root, ['--allow-fs-read=*', '--allow-fs-write=' + root]);
  assert.equal(next.status, 0, next.stderr);
  assert.match(next.stdout, /spill completed/);
  assert.deepEqual(list(root), [path.basename(dead.dir)]);
  const after = fs.lstatSync(dead.body, {bigint:true});
  assert.deepEqual([after.dev, after.ino, after.size, after.nlink], [before.dev, before.ino, before.size, before.nlink]);
  spill(root);
  assert.deepEqual(list(root), []);
});

for (const layout of ['explicit','default']) {
  for (const next of ['explicit','default']) test('killed ' + layout + ' creator is collected by the next ' + next + ' spill', posix, () => {
    const root = temporary();
    child(root,'kill',layout);
    const names = fs.readdirSync(root,{recursive:true});
    const leaf = path.join(root,names.find(n => path.basename(n) === 'body'));
    const before = fs.statSync(leaf);
    assert.equal(before.size,0);
    new WorkFile({tempParent:root}).close();
    assert.equal(fs.statSync(leaf).ino,before.ino);
    child(root,'next',next);
    assert.deepEqual(list(root),[], 'next spill left the killed creator’s run');
  });
  for (const mode of ['live-h10','live-candidate']) {
    test(mode + ' keeps its live inode and finishes the ' + layout + ' spill', posix, () => {
      const root = temporary();
      const output = child(root,mode,layout).stdout;
      assert.match(output,/"sameNamedInode":true/);
      assert.match(output,/"recoveryRead":"spill completed"/);
      console.log(output.trim());
      assert.deepEqual(list(root),[]);
    });
  }
}

test('preserves legacy names, foreign namespaces and ineligible same-format entries', posix, () => {
  const root = temporary(), outside = temporary();
  const dead = seed(root), external = body(path.join(outside,'external'));
  const fixture = suffix => path.join(root,dead.prefix+suffix);
  const keep = [
    body(fixture('FULL01'),'keep'), body(fixture('OTHER1'),'','BODY'),
    body(path.join(root,'mem01-record-work-STALE1')),
    body(path.join(root,'mem01-spill-run-unknown-1-STALE1')),
    body(path.join(root,'mem01-spill-run-linux-foreign-1-STALE1'))
  ];
  if (process.platform === 'linux' && process.getuid() === 0) {
    // Positive cleanup control uses the same killed creator's prefix.
    const foreignDir = fixture('FORE01'), foreign = body(foreignDir);
    fs.chownSync(foreignDir,65534,65534); fs.chownSync(foreign,65534,65534);
    const foreignBody = body(fixture('FORE02'));
    fs.chownSync(foreignBody,65534,65534);
    keep.push(foreignDir,foreign,foreignBody);
    console.log(JSON.stringify({test:'foreign-owner preservation',actor:process.getuid(),foreignUid:fs.statSync(foreign).uid}));
  }
  const emptyLegacy = path.join(root,'mem01-record-work-EMPTY1');
  fs.mkdirSync(emptyLegacy,{mode:0o700}); keep.push(emptyLegacy);
  const eligibleEmpty = fixture('EMPTY2'); fs.mkdirSync(eligibleEmpty,{mode:0o700});
  const extra = fixture('EXTRA1'); keep.push(body(extra));
  fs.writeFileSync(path.join(extra,'other'),'keep'); keep.push(path.join(extra,'other'));
  for (const [suffix, make] of [['SYML01',fs.symlinkSync],['HARD01',fs.linkSync]]) {
    const dir = fixture(suffix); fs.mkdirSync(dir,{mode:0o700});
    const leaf = path.join(dir,'body'); make(external,leaf); keep.push(leaf);
  }
  const dirLink = fixture('SYML02'); fs.symlinkSync(outside,dirLink); keep.push(dirLink,external);
  const modes = body(fixture('MODES1')); fs.chmodSync(modes,0o640); keep.push(modes);
  function snapshot(p) {
    const s = fs.lstatSync(p,{bigint:true});
    return [s.dev,s.ino,s.mode,s.uid,s.nlink,s.size,s.isSymbolicLink()?fs.readlinkSync(p):s.isFile()?fs.readFileSync(p):list(p)];
  }
  const before = keep.map(snapshot);
  spill(root);
  assert.equal(fs.existsSync(dead.dir),false);
  assert.equal(fs.existsSync(eligibleEmpty),false);
  assert.deepEqual(keep.map(snapshot),before);
});

test('each independent store scans once, including all compaction files in its 64 entries', posix, () => {
  const root = temporary();
  const fillers = Array.from({length:80},(_,i) => path.join(root,'unrelated-'+i));
  for (const p of fillers) fs.writeFileSync(p,'');
  const options={tempParent:root,bodyBudgetBytes:0,compactionAllowanceBytes:1};
  const held = new CompactRecordStore(options);
  const opendir=fs.opendirSync, readdir=fs.readdirSync;
  let count=0;
  fs.readdirSync=()=>assert.fail('unbounded enumeration');
  fs.opendirSync=(name,options)=>{
    assert.equal(options.bufferSize,1);
    const stream=opendir(name,options), read=stream.readSync.bind(stream);
    stream.readSync=()=>{const e=read(); if(e) count++; return e;};
    return stream;
  };
  syncBuiltinESMExports();
  try {
    for(let i=0;i<15;i++){held.put('agent','agent:k',{iteration:i});held.commit();}
    assert.ok(held.metrics().workFileCompactions>0);
    assert.equal(count,64);
    for(const p of fillers) fs.unlinkSync(p);
    child(root,'kill');
    const next=new CompactRecordStore(options);
    try {next.put('agent','agent:n',{value:'next'});next.commit();}
    finally {next.close();}
    assert.deepEqual(readdir(root),[]);
    assert.equal(count,66);
  } finally {fs.opendirSync=opendir;fs.readdirSync=readdir;syncBuiltinESMExports();held.close();}
});

test('all inspected directories and leaves consume the same 64 entries',posix,()=>{
  const root=temporary(),dead=seed(root);
  for(let i=0;i<95;i++) body(path.join(root,dead.prefix+String(i).padStart(6,'0')));
  const opendir=fs.opendirSync,readdir=fs.readdirSync;
  let entries=0,leaves=0;
  fs.readdirSync=()=>assert.fail('whole-directory scan');
  fs.opendirSync=(name,options)=>{
    assert.equal(options.bufferSize,1);
    const stream=opendir(name,options),read=stream.readSync.bind(stream);
    stream.readSync=()=>{const e=read();if(e){entries++;if(e.name==='body')leaves++;}return e;};
    return stream;
  };
  syncBuiltinESMExports();
  try{spill(root);}finally{fs.opendirSync=opendir;fs.readdirSync=readdir;syncBuiltinESMExports();}
  const removed=96-list(root).length;
  assert.equal(entries,64);
  assert.ok(removed>0&&removed<=32&&leaves>=removed);
  for(const run of list(root))assert.deepEqual(list(path.join(root,run)),['body']);
  console.log(JSON.stringify({entries,leaves,removed,completeSurvivingRuns:96-removed}));
});

function collect(root) { recoverWorkFiles(root, {}); }

for (const mutation of ['new bytes', 'new hard link', 'body replacement', 'directory replacement']) {
  test('preserves the changed inode after ' + mutation, posix, () => {
    const root = temporary(), outside = temporary(), dead = seed(root);
    const saved = path.join(outside, 'saved');
    let changed;
    withHooks(fs, {linkSync(call, src, dst) {
      call(src, dst);
      if (mutation === 'directory replacement') {
        fs.renameSync(dead.dir, saved);
        body(dead.dir, 'replacement directory');
      } else if (mutation === 'body replacement') {
        fs.renameSync(dead.body, saved);
        fs.writeFileSync(dead.body, 'replacement');
      } else if (mutation === 'new hard link') {
        call(dead.body, saved);
      } else fs.writeFileSync(dead.body, 'preserved');
      changed = fs.statSync(dead.body).ino;
    }}, () => collect(root));
    assert.equal(fs.statSync(dead.body).ino, changed);
    if (mutation === 'new bytes') assert.equal(fs.readFileSync(dead.body, 'utf8'), 'preserved');
    if (mutation === 'new hard link') assert.equal(fs.statSync(dead.body).nlink, 2);
    if (mutation === 'body replacement') {
      assert.equal(fs.readFileSync(dead.body,'utf8'), 'replacement');
      assert.equal(fs.statSync(path.join(dead.dir, 'c/b')).ino, fs.statSync(saved).ino);
    }
    if (mutation === 'directory replacement') assert.equal(fs.readFileSync(dead.body,'utf8'), 'replacement directory');
  });
}

test('an occupied forward destination keeps its inode and leaves the original intact', posix, () => {
  const root = temporary(), dead = seed(root), before = fs.statSync(dead.body).ino;
  let occupied;
  withHooks(fs, {linkSync(call, src, dst) {
    fs.writeFileSync(dst, 'occupied', {flag:'wx', mode:0o600});
    occupied = fs.statSync(dst).ino;
    return call(src, dst);
  }}, () => collect(root));
  const claimed = path.join(dead.dir, 'c/b');
  collect(root);
  assert.equal(fs.statSync(claimed).ino, occupied);
  assert.equal(fs.readFileSync(claimed,'utf8'), 'occupied');
  assert.equal(fs.statSync(dead.body).ino, before);
});

test('an occupied original keeps its replacement and the changed claimed inode', posix, () => {
  const root = temporary(), dead = seed(root), before = fs.statSync(dead.body).ino;
  const held = path.join(dead.dir, 'c/b');
  let replacement;
  withHooks(fs, {unlinkSync(call, name) {
    call(name);
    if (path.basename(name) === 'body') {
      fs.writeFileSync(held, 'changed');
      fs.writeFileSync(dead.body, 'replacement', {mode:0o600});
      replacement = fs.statSync(dead.body).ino;
    }
  }}, () => collect(root));
  collect(root);
  assert.equal(fs.statSync(held).ino, before);
  assert.equal(fs.readFileSync(held, 'utf8'), 'changed');
  assert.equal(fs.statSync(dead.body).ino, replacement);
  assert.equal(fs.readFileSync(dead.body, 'utf8'), 'replacement');
});

test('collector makes zero child_process calls while collecting a genuine killed spill', posix, () => {
  const root = temporary();
  seed(root);
  const calls = [];
  const hooks = Object.fromEntries(['spawn','spawnSync','exec','execSync','execFile','execFileSync','fork']
    .map(name => [name, () => { calls.push(name); throw Error(name); }]));
  // r9e N2: the stub throws, so a launch also fails the spill; the launched call is asserted first, by name.
  let failure;
  withHooks(cp, hooks, () => { try { spill(root); } catch (error) { failure = error; } });
  assert.deepEqual(calls, [], `the collector called child_process ${calls.join(', ')}`);
  if (failure !== undefined) throw failure;
  assert.deepEqual(list(root), []);
});

const probe = fileURLToPath(new URL('./support/work-file-claim-probe.mjs', import.meta.url));
function interrupt(root, boundary) {
  const result = spawnSyncBounded(process.execPath, [probe, root, boundary], {encoding:'utf8',timeout:30000});
  assert.equal(result.signal, 'SIGKILL', result.stderr);
}

for (const [boundary, surviving] of [
  ['mkdirSync c', ['run','run/body','run/c']],
  ['linkSync b', ['run','run/body','run/c','run/c/b']],
  ['unlinkSync body', ['run','run/c','run/c/b']],
  ['unlinkSync b', ['run','run/c']],
  ['rmdirSync c', ['run']],
  ['rmdirSync R', []],
  ['rmdirSync W', undefined],
]) {
  test('next pass recovers a collector killed after ' + boundary, posix, () => {
    const root = temporary();
    child(root, 'kill', 'default');
    const [wrapper] = list(root), top = path.join(root, wrapper), [run] = list(top);
    const original = path.join(top, run, 'body'), fd = fs.openSync(original, 'r');
    try {
      const before = fs.fstatSync(fd);
      interrupt(root, boundary);
      const residue = surviving && fs.readdirSync(top, {recursive:true}).map(n => n.replace(run, 'run')).sort();
      assert.deepEqual(residue, surviving);
      if (!surviving) assert.deepEqual(list(root), []);
      const names = (surviving ?? []).filter(n => n.endsWith('/body') || n.endsWith('/b'));
      assert.equal(fs.fstatSync(fd).nlink, names.length);
      for (const name of names) {
        const actual = path.join(top, name.replace('run', run));
        assert.equal(fs.statSync(actual).ino, before.ino);
        assert.ok(Buffer.byteLength(actual) <= Buffer.byteLength(root) + 55);
      }
      child(root, 'next');
      assert.deepEqual(list(root), []);
      assert.equal(fs.fstatSync(fd).nlink, 0);
    } finally { fs.closeSync(fd); }
  });
}

for (const operation of ['mkdir','link']) test('two collector processes competing at ' + operation + ' have a single winner', posix, async () => {
  const trials = Number(process.env.WORK_FILE_RACE_TRIALS ?? 1);
  assert.ok(Number.isSafeInteger(trials) && trials > 0);
  const root = temporary(), dead = seed(root), gate = temporary();
  for (let trial = 0; trial < trials; trial++) {
    if (trial) body(dead.dir);
    if (operation === 'link') fs.mkdirSync(path.join(dead.dir,'c'), {mode:0o700});
    const fd = fs.openSync(dead.body,'r');
    const children = [1,2].map(() => cp.spawn(process.execPath, [probe, root, 'race ' + operation, gate]));
    const results = children.map(p => new Promise((resolve,reject) => {
      let stdout = '', stderr = '';
      p.stdout.on('data', data => stdout += data);
      p.stderr.on('data', data => stderr += data);
      p.on('error', reject);
      p.on('close', code => code === 0 ? resolve(JSON.parse(stdout)) : reject(Error(stderr)));
    }));
    const done = Promise.all(results);
    done.catch(() => {}); // Always join both children in finally, even on a barrier failure.
    try {
      const end = Date.now() + 15000;
      while (!children.every(p => fs.existsSync(path.join(gate, String(p.pid))))) {
        assert.ok(Date.now() < end && children.every(p => p.exitCode === null), 'claim barrier');
        await new Promise(resolve => setTimeout(resolve, 5));
      }
      fs.writeFileSync(path.join(gate, 'go'), '');
      const rows = await done;
      for (const name of ['claims','originalUnlinks','claimUnlinks','collisions']) {
        assert.equal(rows[0][name] + rows[1][name], 1, name);
      }
      assert.equal(rows[0].collisionInode, rows[1].collisionInode);
      if (operation === 'link') assert.equal(rows[0].collisionInode, String(fs.fstatSync(fd,{bigint:true}).ino));
      assert.equal(fs.fstatSync(fd).nlink, 0);
      assert.deepEqual(list(root), []);
    } finally {
      for (const p of children) if (p.exitCode === null) p.kill('SIGKILL');
      await Promise.allSettled(results);
      fs.closeSync(fd);
      for (const name of list(gate)) fs.unlinkSync(path.join(gate,name));
    }
  }
  console.log(JSON.stringify({operation, trials, contendersPerTrial:2, exclusiveLinksPerTrial:1, finalLinks:0}));
});

for (const boundary of ['linkSync body', 'unlinkSync b', 'rmdirSync c']) {
  test('a second interrupted recovery preserves changed bytes after ' + boundary, posix, () => {
    const root = temporary(), dead = seed(root);
    const before = fs.statSync(dead.body);
    interrupt(root, 'unlinkSync body');
    fs.writeFileSync(path.join(dead.dir,'c/b'), 'recover my name');
    interrupt(root, boundary);
    collect(root);
    assert.deepEqual(list(dead.dir), ['body']);
    assert.equal(fs.statSync(dead.body).ino, before.ino);
    assert.equal(fs.statSync(dead.body).nlink, 1);
    assert.equal(fs.readFileSync(dead.body,'utf8'), 'recover my name');
  });
}

test('a failed pin creates no staging residue and a normal retry collects the run', posix, () => {
  const root = temporary(), dead = seed(root), before = fs.statSync(dead.body).ino;
  let failures = 0;
  const open = fs.openSync;
  fs.openSync = (name, flags, ...args) => {
    if (path.basename(name) === 'body' && !(flags & fs.constants.O_CREAT)) {
      failures++;
      throw Object.assign(Error(), {code:'EMFILE'});
    }
    return open(name, flags, ...args);
  };
  syncBuiltinESMExports();
  try { spill(root); }
  finally { fs.openSync = open; syncBuiltinESMExports(); }
  assert.equal(failures, 1);
  assert.deepEqual(list(root), [path.basename(dead.dir)]);
  assert.equal(fs.statSync(dead.body).ino, before);
  spill(root);
  assert.deepEqual(list(root), []);
});

function countDirectoryEntries(run, observe = () => {}) {
  const open = fs.opendirSync, whole = fs.readdirSync;
  let count = 0;
  fs.readdirSync = () => assert.fail('unbounded directory read');
  fs.opendirSync = (name, options) => {
    assert.equal(options.bufferSize, 1);
    const stream = open(name, options), read = stream.readSync.bind(stream);
    stream.readSync = () => {
      const entry = read();
      if (entry) observe(entry, ++count);
      return entry;
    };
    return stream;
  };
  syncBuiltinESMExports();
  try { run(); return count; }
  finally { fs.opendirSync = open; fs.readdirSync = whole; syncBuiltinESMExports(); }
}

test('atomic rmdir preserves an extra entry arriving at the 64-entry boundary', posix, () => {
  const root = temporary(), dead = seed(root);
  fs.unlinkSync(dead.body);
  for (let i = 0; i < 70; i++) fs.mkdirSync(path.join(root, dead.prefix + String(i).padStart(6,'0')), {mode:0o700});
  let extra;
  const entries = countDirectoryEntries(() => withHooks(fs, {rmdirSync(call, name) {
    if (!extra) {
      extra = path.join(root, path.basename(name), 'added');
      fs.writeFileSync(extra, 'preserved');
    }
    return call(name);
  }}, () => collect(root)), (entry, seen) => {
    if (seen < 63) fs.chmodSync(path.join(root,entry.name),0o750);
  });
  assert.equal(entries,64);
  assert.equal(fs.readFileSync(extra,'utf8'),'preserved');
});

test('a body changed immediately before the last identity check retains its name', posix, () => {
  const root = temporary(), dead = seed(root), ino = fs.statSync(dead.body).ino;
  let write = false;
  withHooks(fs, {
    linkSync(call, ...args) { call(...args); write = true; },
    lstatSync(call, name, ...args) {
      if (write && path.basename(name) === 'body') { write = false; fs.writeFileSync(dead.body, 'last check'); }
      return call(name, ...args);
    },
  }, () => collect(root));
  assert.equal(fs.statSync(dead.body).ino, ino);
  assert.equal(fs.readFileSync(dead.body,'utf8'), 'last check');
  assert.deepEqual(list(dead.dir), ['body']);
});

test('inspect metadata, shared passes and replacements share the 64-entry limit', posix, () => {
  const root = temporary(), ledger = new OwnerMemoryLedger(), token = {};
  for (let i = 0; i < 80; i++) fs.writeFileSync(path.join(root, 'other-' + i), '');
  const one = new InspectMetadataWork(root, {}, ledger), two = new InspectMetadataWork(root, {}, ledger);
  const store = new CompactRecordStore({tempParent:root, memoryLedger:ledger, bodyBudgetBytes:0});
  const explicit = () => new CompactRecordStore({tempParent:root, [workPass]:token, bodyBudgetBytes:0});
  const a = explicit(), b = explicit();
  try {
    const ledgerEntries = countDirectoryEntries(() => {
      one.table('a').set(1,'first');
      two.table('b').set(2,'second');
      store.put('agent','agent:k',{v:3}); store.commit();
    });
    const tokenEntries = countDirectoryEntries(() => {
      for (const s of [a,b]) { s.put('agent','agent:k',{v:4}); s.commit(); }
    });
    assert.equal(ledgerEntries,64);
    assert.equal(tokenEntries,64);
    console.log(JSON.stringify({ledgerEntries, tokenEntries}));
  } finally { b.close(); a.close(); store.close(); two.close(); one.close(); ledger.close(); }
});

test('an owned wrapper and its pass spend one allowance across both root layouts', posix, () => {
  const root = temporary(), saved = process.env.TMPDIR, token = {};
  for (let i = 0; i < 80; i++) fs.writeFileSync(path.join(root, 'unrelated-' + i), '');
  process.env.TMPDIR = root;
  let parent;
  try {
    parent = newWorkParent('inspect');
    const files = [new WorkFile({tempParent:parent, [workPass]:token}),
      new WorkFile({tempParent:parent}), new WorkFile({tempParent:root, [workPass]:token})];
    try {
      assert.equal(countDirectoryEntries(() => { for (const f of files) f.append(Buffer.from('test')); }), 64);
    } finally { for (const f of files) f.close(); }
  } finally {
    if (parent) { releaseWorkParent(parent); fs.rmdirSync(parent); }
    if (saved === undefined) delete process.env.TMPDIR; else process.env.TMPDIR = saved;
  }
});

test('shared temporary roots admit only wrappers and private roots also admit direct runs', posix, () => {
  const root = temporary(), dead = seed(root);
  fs.chmodSync(root, 0o755);
  try {
    child(root,'kill','default');
    child(root,'next','default');
    assert.deepEqual(list(root), [path.basename(dead.dir)]);
    assert.equal(fs.statSync(dead.body).size, 0);
  } finally { fs.chmodSync(root,0o700); }
  spill(root);
  assert.deepEqual(list(root), []);
});

test('unqualified, live and mismatched collector claims survive at their original inodes', posix, () => {
  const root = temporary(), dead = seed(root), original = path.basename(dead.dir);
  const creator = dead.pid;
  const keep = [];
  for (const kind of ['live','wrong-inode','pidless','unknown-scope']) {
    const dir = fs.mkdtempSync(path.join(root,'stage-')), ino = fs.statSync(dir).ino;
    const name = {'live':`.mem01-claim-${process.pid}-${ino}-${original}`,
      'wrong-inode':`.mem01-claim-${creator}-0-${original}`, 'pidless':'.mem01-claim-OLD001',
      'unknown-scope':`.mem01-claim-${creator}-${ino}-mem01-spill-run-unknown-123-STALE1`}[kind];
    const dest = path.join(root, name);
    fs.renameSync(dir,dest); keep.push([dest,ino]);
  }
  spill(root);
  assert.ok(!fs.existsSync(dead.dir));
  for (const [name,ino] of keep) assert.equal(fs.statSync(name).ino, ino);
});

test('a dead claim with changed contents returns to a free original without losing the change', posix, () => {
  const root = temporary(), dead = seed(root), before = fs.statSync(dead.body).ino;
  const name = path.basename(dead.dir);
  const legacy = path.join(root, `.mem01-claim-${dead.pid}-${fs.statSync(dead.dir).ino}-${name}`);
  fs.renameSync(dead.dir, legacy);
  fs.writeFileSync(path.join(legacy,'body'), 'recover my name');
  assert.equal(fs.existsSync(dead.dir), false);
  spill(root);
  assert.deepEqual(list(root), [path.basename(dead.dir)]);
  assert.equal(fs.statSync(dead.body).ino, before);
  assert.equal(fs.readFileSync(dead.body, 'utf8'), 'recover my name');
});

test('a bounded scan makes progress in a root full of legacy claims', posix, () => {
  const root = temporary(), dead = seed(root);
  fs.unlinkSync(dead.body);
  fs.rmdirSync(dead.dir);
  for (let i = 0; i < 70; i++) {
    const name = dead.prefix + String(i).padStart(6,'0');
    const original = path.join(root,name);
    body(original);
    fs.renameSync(original,path.join(root,`.mem01-claim-${dead.pid}-${fs.statSync(original).ino}-${name}`));
  }
  assert.equal(countDirectoryEntries(() => collect(root)), 64);
  assert.ok(list(root).length < 70);
  for (let pass = 0; pass < 4 && list(root).length; pass++) collect(root);
  assert.deepEqual(list(root),[]);
});

test('legacy rollback preserves an occupied empty directory and the claimed bytes', posix, () => {
  const root = temporary(), dead = seed(root);
  const legacy = path.join(root, `.mem01-claim-${dead.pid}-${fs.statSync(dead.dir).ino}-${path.basename(dead.dir)}`);
  fs.renameSync(dead.dir, legacy);
  const leaf = path.join(legacy,'body');
  fs.writeFileSync(leaf, 'preserved');
  fs.mkdirSync(dead.dir, {mode:0o750});
  const occupied = fs.statSync(dead.dir), claimed = fs.statSync(leaf);
  collect(root);
  assert.equal(fs.statSync(dead.dir).ino, occupied.ino);
  assert.deepEqual(list(dead.dir), []);
  assert.equal(fs.statSync(leaf).ino, claimed.ino);
  assert.equal(fs.readFileSync(leaf,'utf8'), 'preserved');
});

for (const boundary of ['mkdirSync R','renameSync legacy']) {
  test('interrupted legacy restoration resumes after ' + boundary, posix, () => {
    const root = temporary(), dead = seed(root), before = fs.statSync(dead.body);
    const legacy = path.join(root, `.mem01-claim-${dead.pid}-${fs.statSync(dead.dir).ino}-${path.basename(dead.dir)}`);
    fs.renameSync(dead.dir, legacy);
    fs.writeFileSync(path.join(legacy,'body'), 'changed legacy bytes');
    interrupt(root, boundary);
    collect(root);
    assert.deepEqual(list(root), [path.basename(dead.dir)]);
    assert.equal(fs.statSync(dead.body).ino, before.ino);
    assert.equal(fs.statSync(dead.body).nlink, 1);
    assert.equal(fs.readFileSync(dead.body,'utf8'), 'changed legacy bytes');
  });
}

test('four spare descriptors leave no separate claim and a full-capacity retry clears the root', posix, () => {
  const root = temporary(), dead = seed(root), before = fs.statSync(dead.body).ino;
  const result = spawnSyncBounded('/bin/sh', ['-c','ulimit -n 64 && exec "$@"','spill',
    process.execPath, worker, 'four-spare', 'explicit', root], {encoding:'utf8', env:{...process.env,TMPDIR:root}}, 60_000);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /spill completed/);
  const afterPressure = list(root);
  if (afterPressure.length) {
    assert.deepEqual(afterPressure, [path.basename(dead.dir)]);
    assert.equal(fs.statSync(dead.body).ino, before);
  }
  child(root, 'next', 'explicit');
  assert.deepEqual(list(root), []);
  console.log(JSON.stringify({spare:4, afterPressure, afterRetry:[]}));
});
