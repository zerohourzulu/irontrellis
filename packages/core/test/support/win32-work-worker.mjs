// f21 (SPEC-F21-02 section 8): one scenario of the Windows work-file tests in a fresh process, so that a source mutant
// (support/win32-mutants.mjs, IT_F21_MUTANT) or the base head (IT_F21_REPO) can be loaded in place of this tree. Prints one
// JSON line: what the scenario observed, and which mutant entries were applied.
//   node --conditions=irontrellis-test win32-work-worker.mjs <scenario> '<json args>'
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import cp from 'node:child_process';
import { spawnSyncBounded } from './bounded-child.mjs'; // MR-475 addendum: bounded, the hang named
import {syncBuiltinESMExports} from 'node:module';
import {fileURLToPath, pathToFileURL} from 'node:url';
import {applyMutants} from './win32-mutants.mjs';
import {aclOf, sys32} from './win32-acl.mjs';

const [scenario, json] = process.argv.slice(2);
const args = JSON.parse(json ?? '{}');
const repo = process.env.IT_F21_REPO ?? fileURLToPath(new URL('../../../../', import.meta.url));
const mutants = process.env.IT_F21_MUTANT ? applyMutants(process.env.IT_F21_MUTANT.split(',')) : undefined;
const core = (p) => import(pathToFileURL(path.join(repo, 'packages/core/src', p)).href);
if (args.temp !== undefined) { process.env.TEMP = args.temp; process.env.TMP = args.tmp ?? args.temp; }
if (args.unsetTemp) delete process.env.TEMP;
if (args.tmpOnly !== undefined) process.env.TMP = args.tmpOnly;
if (args.tmpdir !== undefined) process.env.TMPDIR = args.tmpdir;
if (args.systemRoot !== undefined) process.env.SystemRoot = args.systemRoot;
if (args.release !== undefined) { os.release = () => args.release; syncBuiltinESMExports(); }

const tree = (root) => { try { return fs.readdirSync(root, {recursive: true}).map(String).sort(); } catch (e) { return 'ERR ' + e.code; } };
const describe = (e) => e === undefined ? undefined : {name: e?.name, message: e?.message, code: e?.code, detail: e?.detail,
  cause: e?.cause === undefined ? undefined : {code: e.cause?.code, message: e.cause?.message}, cleanup: e?.cleanupErrors?.map?.((c) => c?.code ?? c?.message),
  errors: Array.isArray(e?.errors) ? e.errors.map((x) => ({code: x?.code, detail: x?.detail, message: x?.message})) : undefined};
function block(ms) { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); }
/** Wait until a file exists (a rendezvous with a helper in another process). */
function waitFor(file, ms = 60000) { const end = Date.now() + ms; while (!fs.existsSync(file)) { if (Date.now() > end) throw new Error('timed out waiting for ' + file); block(25); } }

async function workFile(cls) {
  return cls === 'mem' ? (await core('mem-internal/work-file.ts')).WorkFile : (await core('s1/work-file.ts')).WorkFile;
}
const bodyPath = (root) => { const t = tree(root); const hit = Array.isArray(t) ? t.find((n) => n.endsWith('body') && fs.lstatSync(path.join(root, n)).isFile()) : undefined; return hit && path.join(root, hit); };

const scenarios = {
  // MR-192 (a): a library open of history facts on a small history this scenario writes (the F parent made and read back
  // before any ledger exists), every
  // buffer the owner's ledger is shown at each sample collected. Reports whether the parent's two ACL notes were among them:
  // the whoami note (latin1, the user's SID) and the read-back note (UTF-16LE, an SDDL line).
  async factsNotes(a) {
    const {LEDGER} = await import(pathToFileURL(path.join(repo, 'packages/core/test/support/seams-live.mjs')).href);
    const {createLocalDomain, createLocalOwner} = await core('owner.ts'), {openHistoryFacts} = await core('history-facts.ts');
    const file = path.join(a.history, 'history.jsonl');
    let tick = 1000;
    const owner = await createLocalOwner({historyFile: file, owner: 'owner', controller: 'controller', now: () => ++tick, witness: false, domain: createLocalDomain()});
    for (let i = 0; i < 3; i++) await owner.createAgent({id: 'agent:' + i});
    await owner.flush(); owner.close();
    const seen = new Set();
    LEDGER.buffers = (_owner, read) => () => read({provider(_name, _line, values) { for (const b of values) seen.add(b); }, scope(_line, buffers) { for (const b of buffers) seen.add(b); }, text() {}});
    const fd = fs.openSync(file, 'r');
    let error;
    try { const facts = openHistoryFacts({history: {fd, size: fs.fstatSync(fd).size}, companions: {pin: {bytes: fs.readFileSync(file + '.head'), label: file + '.head'}}, witness: false}); facts.identity(); facts.close(); }
    catch (e) { error = describe(e); } finally { fs.closeSync(fd); delete LEDGER.buffers; }
    const text = (b, enc) => Buffer.from(b.buffer, b.byteOffset, b.byteLength).toString(enc);
    const all = [...seen];
    return {error, buffers: all.length,
      sidNote: all.filter((b) => /^"[^"]*","S-1-5-[\d-]+"\s*$/.test(text(b, 'latin1'))).length,
      saveNote: all.filter((b) => text(b, 'utf16le').includes('D:PAI(')).length,
      parentGone: !fs.existsSync(a.temp) || tree(a.temp).length === 0};
  },
  // Tests 1, 2, 3, 4, 6, 7, 20, 21, 22, 28, 32, 34, 38 and the base contrasts: one work file, observed at its hooks.
  async open(a) {
    const WorkFile = await workFile(a.cls);
    const obs = {wrote: 0, unlinkHook: 0, faults: {}};
    const watch = a.watch ?? a.temp ?? a.parent;
    const counts = {spawnSync: [], mkdtempSync: [], made: [], opendirSync: [], unlinkSync: 0, rmdirSync: 0, openSync: []};
    if (a.wrap) {
      const real = {spawnSync: cp.spawnSync, mkdtempSync: fs.mkdtempSync, opendirSync: fs.opendirSync, unlinkSync: fs.unlinkSync, rmdirSync: fs.rmdirSync, openSync: fs.openSync};
      let whoami = 0;
      cp.spawnSync = function (file, argv, options) {
        counts.spawnSync.push({file, args: argv, shell: options?.shell ?? false});
        if (a.plant && /whoami\.exe$/i.test(file) && ++whoami === 1) {
          // MR-212 H1: the real whoami runs; then, before the spawn returns (the note's descriptor still open in this process),
          // the second account's helper tries to replace the note by name with a line naming a group both accounts are in.
          const r = real.spawnSync.apply(this, arguments);
          const id = String(process.pid), note = path.join(counts.made.at(-1), 'acl');
          fs.writeFileSync(path.join(a.secondAccount, 'plant-' + id + '.json'), JSON.stringify({note, line: a.plant.line}));
          waitFor(path.join(a.secondAccount, 'plantresp-' + id + '.json'));
          obs.plant = JSON.parse(fs.readFileSync(path.join(a.secondAccount, 'plantresp-' + id + '.json'), 'utf8'));
          return r;
        }
        if (a.extraGrant && /icacls\.exe$/i.test(file) && argv?.[1] === '/save') {
          // Test 32 (ii): after the real "set", one more entry is added with the real icacls before the read-back.
          real.spawnSync(sys32('icacls.exe'), [argv[0], '/grant', a.extraGrant], {encoding: 'latin1'});
        }
        return real.spawnSync.apply(this, arguments);
      };
      fs.mkdtempSync = function (p) { counts.mkdtempSync.push(String(p)); const made = real.mkdtempSync.apply(this, arguments); counts.made.push(String(made)); return made; };
      fs.opendirSync = function (p) { counts.opendirSync.push(String(p)); return real.opendirSync.apply(this, arguments); };
      fs.unlinkSync = function () { counts.unlinkSync++; return real.unlinkSync.apply(this, arguments); };
      fs.rmdirSync = function () { counts.rmdirSync++; return real.rmdirSync.apply(this, arguments); };
      let swapped = false;
      fs.openSync = function (p, flags) {
        counts.openSync.push({path: String(p), flags});
        if (a.swapRunAtCreate && !swapped && String(p).endsWith('\\body') && (flags & fs.constants.O_CREAT) !== 0) {
          // MR-212 L7: between the read-back and the create, the verified run folder is moved aside and a folder that admits
          // everyone is put at its path.
          swapped = true;
          const run = path.dirname(String(p));
          fs.renameSync(run, run + '-moved');
          fs.mkdirSync(run);
          real.spawnSync(sys32('icacls.exe'), [run, '/grant', '*S-1-1-0:(OI)(CI)F'], {encoding: 'latin1'});
          obs.swappedRun = run;
        }
        return real.openSync.apply(this, arguments);
      };
      syncBuiltinESMExports();
    }
    let holder;
    const work = new WorkFile({
      ...(a.parent === undefined ? {} : {tempParent: a.parent}),
      fault(op, context) {
        obs.faults[op] = (obs.faults[op] ?? 0) + 1;
        if (op === 'unlink') {
          obs.unlinkHook++;
          if (process.platform === 'linux' && context.fd !== undefined) { try { obs.fdTarget = fs.readlinkSync('/proc/self/fd/' + context.fd); } catch (e) { obs.fdTarget = e.code; } }
          obs.unlinkTree = tree(watch);
          obs.body = bodyPath(watch);
          if (a.realWatch) obs.unlinkRealTree = tree(a.realWatch);
          if (a.aclAtUnlink && obs.body) {
            const run = path.dirname(obs.body);
            obs.acl = {run: aclOf(run, a.scratch), parent: aclOf(path.dirname(run), a.scratch), body: aclOf(obs.body, a.scratch)};
          }
          if (a.link && obs.body) fs.linkSync(obs.body, a.link);
          if (a.holdRunMs && obs.body) {
            // Test 33: a process whose current folder is the run folder holds that folder, so it cannot be removed.
            const ready = path.join(a.scratch, 'holder-ready-' + process.pid);
            holder = cp.spawn(process.execPath, ['-e', "require('fs').writeFileSync(process.argv[1], ''); setTimeout(() => {}, " + a.holdRunMs + ')', ready], {cwd: path.dirname(obs.body), stdio: 'ignore'});
            waitFor(ready);
            obs.holderPid = holder.pid;
          }
          if (a.secondAccount && obs.body) {
            // Test 31: ask the helper of the second account to try the run folder and the body, and wait for its answer.
            const id = String(process.pid);
            fs.writeFileSync(path.join(a.secondAccount, 'request-' + id + '.json'), JSON.stringify({run: path.dirname(obs.body), body: obs.body, keep: a.secondKeep === true}));
            waitFor(path.join(a.secondAccount, 'response-' + id + '.json'));
            obs.second = JSON.parse(fs.readFileSync(path.join(a.secondAccount, 'response-' + id + '.json'), 'utf8'));
          }
        }
        if (a.fault && a.fault.op === op && !obs.faulted) {
          obs.faulted = true;
          if (a.fault.short) return {maximumBytes: context.length - 1};
          if (a.fault.cut) { fs.ftruncateSync(context.fd, context.offset); return; }
          throw Object.assign(new Error('synthetic ' + op + ' fault'), {code: a.fault.code});
        }
      },
      wrote(fd, offset, length) {
        obs.wrote++;
        if (obs.wrote === 1) {
          obs.fd = fd;
          obs.wroteTree = tree(watch);
          const named = bodyPath(watch);
          obs.wroteBodySize = named === undefined ? null : fs.statSync(named).size;
          if (named !== undefined) { try { obs.wroteBodyText = fs.readFileSync(named, 'latin1'); } catch (e) { obs.wroteBodyText = e.code; } }
          if (a.secondAccount && a.secondKeep) {
            const id = String(process.pid);
            fs.writeFileSync(path.join(a.secondAccount, 'readreq-' + id + '.json'), '{}');
            waitFor(path.join(a.secondAccount, 'readresp-' + id + '.json'));
            obs.secondRead = JSON.parse(fs.readFileSync(path.join(a.secondAccount, 'readresp-' + id + '.json'), 'utf8'));
          }
          obs.wroteNlink = fs.fstatSync(fd).nlink;
          if (a.linkRead) obs.throughLink = fs.existsSync(a.link) ? fs.readFileSync(a.link, 'latin1') : 'ENOENT';
          if (a.secondProcess) {
            // Test 2: another process tries the former body path and every path under the parent.
            const probe = "const fs=require('fs'),p=require('path');const [body,root]=process.argv.slice(1);const o={};" +
              "try{const fd=fs.openSync(body,'r');const b=Buffer.alloc(64);const n=fs.readSync(fd,b,0,64,0);fs.closeSync(fd);o.body=b.toString('latin1',0,n);}catch(e){o.body=e.code;}" +
              "o.tree=[];o.opens={};try{for(const n of fs.readdirSync(root,{recursive:true})){o.tree.push(n);try{const s=fs.lstatSync(p.join(root,n));if(s.isFile()){o.opens[n]=fs.readFileSync(p.join(root,n),'latin1');}}catch(e){o.opens[n]=e.code;}}}catch(e){o.tree=e.code;}" +
              "console.log(JSON.stringify(o));";
            const r = spawnSyncBounded(process.execPath, ['-e', probe, obs.body ?? path.join(watch, 'missing'), watch], {encoding: 'utf8'}, 60_000);
            obs.second = JSON.parse(r.stdout.trim() || '{}');
          }
        }
      },
    });
    const bytes = Buffer.from(a.bytes ?? 'RECORD-BYTES-f21');
    const t0 = Date.now();
    try { work.append(bytes); obs.readBack = work.read(0, bytes.length).toString('latin1'); if (a.second) work.append(bytes); }
    catch (e) { obs.error = describe(e); }
    obs.ms = Date.now() - t0;
    if (a.appendAgain) { try { work.append(bytes); } catch (e) { obs.againError = describe(e); } }
    if (a.read !== undefined && obs.error === undefined) { try { obs.read = work.read(0, bytes.length).toString('latin1'); } catch (e) { obs.readError = describe(e); } }
    if (holder) await new Promise((r) => holder.exitCode !== null ? r() : holder.once('exit', r));
    let fd;
    try { fd = work.close(); } catch (e) { obs.closeError = describe(e); }
    if (obs.fd !== undefined) { try { fs.fstatSync(obs.fd); obs.fdAfterClose = 'VALID'; } catch (e) { obs.fdAfterClose = e.code; } }
    if (a.closeAgain) { try { work.close(); obs.secondClose = 'silent'; } catch (e) { obs.secondClose = describe(e); } }
    obs.afterTree = tree(watch);
    if (a.realWatch) obs.afterRealTree = tree(a.realWatch);
    if (a.link) { try { obs.linkSize = fs.statSync(a.link).size; obs.linkText = fs.readFileSync(a.link, 'latin1'); } catch (e) { obs.linkSize = e.code; } }
    if (a.wrap) obs.counts = counts;
    return obs;
  },

  // Test 8: a child process does not inherit a body descriptor.
  async inherit(a) {
    const {openWindowsBody} = await core('s1/work-file.ts');
    const seen = [];
    const open = fs.openSync;
    fs.openSync = function (p, flags) { seen.push({path: String(p), flags}); return open.apply(this, arguments); };
    syncBuiltinESMExports();
    const twin = path.join(a.dir, 'twin');
    const fd = openWindowsBody(twin);
    const WorkFile = await workFile('s1');
    const work = new WorkFile({tempParent: a.parent});
    work.append(Buffer.from('x'));
    work.close();
    fs.openSync = open; syncBuiltinESMExports();
    const flags = {twin: seen.find((s) => s.path === twin)?.flags, body: seen.find((s) => s.path.endsWith('body'))?.flags};
    const child = cp.spawn(process.execPath, ['-e', 'setTimeout(() => {}, 2500)'], {stdio: a.give ? ['pipe', 'pipe', 'pipe', fd] : a.stdio});
    await new Promise((r) => setTimeout(r, 300));
    fs.closeSync(fd);
    const tryOpen = () => { try { fs.closeSync(fs.openSync(twin, 'r')); return 'OPENED'; } catch (e) { return e.code; } };
    const whileAlive = tryOpen();
    await new Promise((r) => child.exitCode !== null ? r() : child.once('exit', r));
    await new Promise((r) => setTimeout(r, 100));
    const afterExit = tryOpen();
    return {flags, whileAlive, afterExit};
  },

  // Test 9 and runner H: a worker killed at a stage. Reports the stage on stdout, then kills itself, throws, or waits for the parent.
  async kill(a) {
    const stageReached = () => {
      fs.writeSync(1, JSON.stringify({stage: a.stage, pid: process.pid}) + '\n');
      if (a.how === 'self') process.kill(process.pid, 'SIGKILL');
      if (a.how === 'parent') block(60000);
      if (a.how === 'exception') throw Object.assign(new Error('uncaught test exception'), {fatal: true});
    };
    if (a.stage === 'privacy') {
      // After the folder is made and its read-back note written: the spawnSync of the read-back returns, then the stage.
      const real = cp.spawnSync;
      cp.spawnSync = function (file, argv) { const r = real.apply(this, arguments); if (/icacls\.exe$/i.test(file) && argv?.[1] === '/save') stageReached(); return r; };
      syncBuiltinESMExports();
    }
    if (a.stage === 'compaction') {
      const {CompactRecordStore} = await core('s1/compact-record-store.ts');
      let compacting = false;
      const store = new CompactRecordStore({...(a.parent === undefined ? {} : {tempParent: a.parent}), bodyBudgetBytes: 0, compactionAllowanceBytes: 128, keyCacheBytes: 0, extentCacheBytes: 0,
        wrote() { if (compacting) stageReached(); }});
      for (let i = 0; i < 24; i++) {
        store.put('agent', 'one', {id: 'one', version: i, padding: 'x'.repeat(96 + i)});
        const m = store.metrics();
        compacting = m.workFileLength - m.workFileLiveBytes > 128 && m.workFileLength - m.workFileLiveBytes > m.workFileLiveBytes;
        store.commit();
      }
      store.close();
      return {reached: false};
    }
    const WorkFile = await workFile(a.cls);
    const work = new WorkFile({...(a.parent === undefined ? {} : {tempParent: a.parent}),
      fault(op) { if (op === 'create' && a.stage === 'create') stageReached(); if (op === 'unlink' && a.stage === 'unlink') stageReached(); },
      wrote() { if (a.stage === 'write') stageReached(); }});
    work.append(Buffer.from('RECORD-BYTES-f21'));
    work.close();
    return {reached: false};
  },

  // Test 14: the change stamp on a nameless file.
  async changestamp() {
    const WorkFile = await workFile('s1');
    const work = new WorkFile({});
    work.append(Buffer.from('one'));
    const a = work.changeStamp();
    block(3000);
    const b = work.changeStamp();
    work.append(Buffer.from('two'));
    const c = work.changeStamp();
    work.close();
    const s = (x) => JSON.stringify(x, (k, v) => typeof v === 'bigint' ? String(v) : v);
    return {idleEqual: s(a) === s(b), afterWriteDiffers: s(b) !== s(c), a: s(a), b: s(b), c: s(c)};
  },

  // Tests 15 to 19, 35, 36: one work-file open whose pass runs over the planted residue.
  async pass(a) {
    const WorkFile = await workFile(a.cls);
    const obs = {};
    if (a.countReads) {
      // The pass's reads only: a listing of a folder this process made (MR-212 L6: the work file's own read-back lists its new
      // W parent) is not counted.
      const proto = fs.Dir.prototype, read = proto.readSync, made = new Set(), own = new WeakSet();
      const mkdtemp = fs.mkdtempSync, opendir = fs.opendirSync;
      fs.mkdtempSync = function () { const r = mkdtemp.apply(this, arguments); made.add(String(r).toLowerCase()); return r; };
      fs.opendirSync = function (p) { const d = opendir.apply(this, arguments); if (made.has(String(p).toLowerCase())) own.add(d); return d; };
      syncBuiltinESMExports();
      obs.reads = 0;
      proto.readSync = function () { const r = read.apply(this, arguments); if (r && !own.has(this)) obs.reads++; return r; };
    }
    if (a.swap) {
      // Test 35: the pass's first look at the planted body returns, then the file is swapped for another.
      const lstat = fs.lstatSync;
      let swapped = false;
      fs.lstatSync = function (p) {
        const r = lstat.apply(this, arguments);
        if (!swapped && String(p).toLowerCase() === a.swap.body.toLowerCase()) {
          swapped = true;
          fs.renameSync(a.swap.body, a.swap.away);
          if (a.swap.with === 'byte') fs.writeFileSync(a.swap.body, 'X');
          else { fs.writeFileSync(a.swap.other, ''); fs.linkSync(a.swap.other, a.swap.body); }
          obs.swapped = true;
        }
        return r;
      };
      syncBuiltinESMExports();
    }
    if (a.finalPathFlip) {
      // MR-212 L1: after its first answer for this folder, Windows reports it somewhere else (a swap the pass's lstat cannot
      // see, such as a hidden junction put in place after the last look).
      const native = fs.realpathSync.native, flip = a.finalPathFlip.toLowerCase();
      let asked = 0;
      fs.realpathSync.native = function (p) { const r = native.apply(this, arguments); if (String(p).toLowerCase() === flip && ++asked > 1) { obs.flipped = asked - 1; return r + '-elsewhere'; } return r; };
    }
    if (a.wrapSpawn) { const real = cp.spawnSync; obs.spawns = 0; cp.spawnSync = function () { obs.spawns++; return real.apply(this, arguments); }; syncBuiltinESMExports(); }
    if (a.startAt) { while (Date.now() < a.startAt) block(5); }
    const work = new WorkFile({...(a.parent === undefined ? {} : {tempParent: a.parent}),
      fault(op) { if (op === 'create' && a.wrapSpawn) obs.spawnsBeforePass = obs.spawns; if (op === 'unlink' && a.pauseAtUnlink) { fs.writeFileSync(a.pauseAtUnlink + '.reached', ''); waitFor(a.pauseAtUnlink + '.go'); } }});
    try { work.append(Buffer.from('fresh')); obs.read = work.read(0, 5).toString(); } catch (e) { obs.error = describe(e); }
    try { work.close(); } catch (e) { obs.closeError = describe(e); }
    // MR-218 item 1: the folders where the pass stopped at its cap, as Core hands them to the command (absent before MR-218).
    if (a.stops) { const {takeWorkCleanupStops} = await core('s1/work-file-recovery.ts'); obs.stops = typeof takeWorkCleanupStops === 'function' ? takeWorkCleanupStops() : 'NO REPORT'; }
    return obs;
  },

  // MR-212 L6: the read-back of a run in a caller's parent that holds a.entries other names. Reports how many names of the
  // parent were read (any listing call) while verifyWorkRun ran.
  async verifyNames(a) {
    const {newRun, verifyWorkRun} = await core('s1/work-file-recovery.ts');
    for (let i = 0; i < a.entries; i++) fs.writeFileSync(path.join(a.parent, 'n' + String(i).padStart(5, '0')), '');
    const run = newRun(a.parent);
    const parent = a.parent.toLowerCase(), mine = (p) => String(p).toLowerCase() === parent;
    let names = 0, listings = 0;
    const readdir = fs.readdirSync, opendir = fs.opendirSync, dirRead = fs.Dir.prototype.readSync, watched = new WeakSet();
    fs.readdirSync = function (p) { const r = readdir.apply(this, arguments); if (mine(p)) { listings++; names += r.length; } return r; };
    fs.opendirSync = function (p) { const d = opendir.apply(this, arguments); if (mine(p)) { listings++; watched.add(d); } return d; };
    fs.Dir.prototype.readSync = function () { const r = dirRead.apply(this, arguments); if (r && watched.has(this)) names++; return r; };
    syncBuiltinESMExports();
    let error;
    try { verifyWorkRun(a.parent, run, false); } catch (e) { error = describe(e); }
    fs.readdirSync = readdir; fs.opendirSync = opendir; fs.Dir.prototype.readSync = dirRead; syncBuiltinESMExports();
    fs.rmdirSync(run);
    return {error, names, listings};
  },

  // MR-212 H1 (any platform): the user id that section 3A grants. whoami and icacls are stood in for, as in test 30: whoami
  // writes a.lines[i] at its i-th call (the last line repeats) to the descriptor it is given; icacls records the SID each
  // "set" grants, and /save writes the four entries for it (plus an Everyone entry at the save numbered a.extraEntryAt). With
  // a.plant, while whoami runs the note is replaced by name (renamed away, a new file put in its place holding a.plant), the
  // way another account with Modify on TEMP could; on Windows the attempt itself is reported. Each of a.calls is one
  // newWorkParent('facts') (made, set, read back).
  async sid(a) {
    const real = cp.spawnSync, made = [], granted = [];
    let whoami = 0, saves = 0, planted;
    const mkdtemp = fs.mkdtempSync;
    fs.mkdtempSync = function () { const r = mkdtemp.apply(this, arguments); made.push(String(r)); return r; };
    cp.spawnSync = function (file, argv, options) {
      const name = path.win32.basename(String(file)).toLowerCase();
      const ok = {status: 0, signal: null, stdout: null, stderr: null};
      if (name === 'whoami.exe') {
        const line = a.lines[Math.min(whoami, a.lines.length - 1)];
        whoami++;
        if (typeof options?.stdio?.[1] === 'number') fs.writeSync(options.stdio[1], line + '\r\n');
        if (a.plant !== undefined && whoami === 1) {
          const note = path.join(made.at(-1), 'acl');
          try { fs.renameSync(note, note + '-away'); fs.writeFileSync(note, a.plant + '\r\n'); planted = 'OK'; } catch (e) { planted = e.code ?? String(e); }
        }
        return ok;
      }
      if (name === 'icacls.exe' && argv[1] === '/save') {
        saves++;
        // As the real icacls: LOCAL SERVICE and NETWORK SERVICE are written as LS and NS (MR-220 N1, VM probe).
        const granted0 = granted.at(-1) ?? 'S-1-0-0', sid = {'S-1-5-19': 'LS', 'S-1-5-20': 'NS'}[granted0] ?? granted0, extra = saves === a.extraEntryAt ? '(A;OICI;FA;;;WD)' : '';
        fs.writeFileSync(argv[2], Buffer.from(path.basename(argv[0]) + '\r\nD:PAI(A;OICI;RC;;;OW)(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;FA;;;' + sid + ')' + extra + '\r\n', 'utf16le'));
        return ok;
      }
      if (name === 'icacls.exe') { if (argv[2] === '/grant:r') granted.push(argv[3].slice(1, argv[3].indexOf(':'))); return ok; }
      return real.apply(this, arguments);
    };
    syncBuiltinESMExports();
    process.env.SystemRoot = 'C:\\Windows';
    const {newWorkParent, releaseWorkParent} = await core('s1/work-file-recovery.ts');
    const realPlatform = process.platform, calls = [];
    try {
      for (let i = 0; i < (a.calls ?? 1); i++) {
        Object.defineProperty(process, 'platform', {value: 'win32'});
        const before = {whoami, granted: granted.length, made: made.length};
        let parent, error;
        try { parent = newWorkParent('facts'); } catch (e) { error = describe(e); }
        Object.defineProperty(process, 'platform', {value: realPlatform});
        calls.push({error, made: parent !== undefined, whoami: whoami - before.whoami, granted: granted.slice(before.granted),
          left: made.slice(before.made).filter((m) => m !== parent && fs.existsSync(m)).map((m) => path.basename(m))});
        if (parent !== undefined) { releaseWorkParent(parent); fs.rmSync(parent, {recursive: true, force: true}); }
      }
    } finally { Object.defineProperty(process, 'platform', {value: realPlatform}); }
    for (const m of made) fs.rmSync(m, {recursive: true, force: true});
    return {calls, planted, whoami};
  },

  // Test 13: seal sweeps on a nameless delete-on-close file pass, and fire on a write between identity and confirm.
  async seal(a) {
    const {OwnerMemoryLedger} = await core('owner-memory-ledger.ts');
    const WorkFile = await workFile('s1');
    const chunk = Buffer.alloc(256 * 1024, 7);
    let passed = 0;
    for (let i = 0; i < a.sweeps; i++) {
      const l = new OwnerMemoryLedger({stage3A: true});
      l.latchSealEligibility();
      const f = new WorkFile({memoryLedger: l});
      for (let j = 0; j < a.chunks; j++) { f.append(chunk); if (j % 4 === 3) block(1); }
      f.retire(); passed++;
      f.close(); l.close();
    }
    const l = new OwnerMemoryLedger({stage3A: true});
    l.latchSealEligibility();
    let hit = false;
    const f = new WorkFile({memoryLedger: l, fault(op, context) { if (op === 'seal' && !hit) { hit = true; fs.writeSync(context.fd, Buffer.from('Z'), 0, 1, 0); } }});
    for (let j = 0; j < a.chunks; j++) f.append(chunk);
    let refusal;
    try { f.retire(); } catch (e) { refusal = describe(e); }
    try { f.close(); } catch { /* poisoned */ }
    try { l.close(); } catch { /* failed */ }
    return {passed, hit, refusal};
  },

  // Test 14 (store half): a 10,000-row store run; full sweeps triggered by the external-change signal.
  async stampStore(a) {
    const {CompactRecordStore} = await core('s1/compact-record-store.ts');
    const store = new CompactRecordStore({tempParent: a.parent, bodyBudgetBytes: 0});
    let fullSweeps = 0, fullSweepsBySignal = 0;
    for (let batch = 0; batch < 10; batch++) {
      for (let i = 0; i < 1000; i++) store.put('agent', 'id-' + batch + '-' + i, {id: 'id-' + batch + '-' + i, padding: 'x'.repeat(40)});
      store.commit();
      store.verifiedRoot();
      const m = store.rootMetrics();
      fullSweeps += Number(m.fullSweeps ?? 0); fullSweepsBySignal += Number(m.fullSweepsBySignal ?? 0);
      block(150);
    }
    const reads = store.metrics().workFileReads;
    store.close();
    return {fullSweeps, fullSweepsBySignal, rows: 10000, reads};
  },

  // Test 30 (any platform): the Windows folder names at the largest process id, with the privacy step standing in as done.
  async names(a) {
    const real = cp.spawnSync;
    const sid = 'S-1-5-21-1-2-3-1001';
    cp.spawnSync = function (file, argv) {
      const name = path.win32.basename(String(file)).toLowerCase();
      if (name === 'whoami.exe') { const out = arguments[2]?.stdio?.[1]; if (typeof out === 'number') fs.writeSync(out, '"host\\user","' + sid + '"\r\n'); return {status: 0, signal: null, stdout: null, stderr: null}; }
      if (name === 'icacls.exe' && argv[1] === '/save') {
        fs.writeFileSync(argv[2], Buffer.from(path.basename(argv[0]) + '\r\nD:PAI(A;OICI;RC;;;OW)(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;FA;;;' + sid + ')\r\n', 'utf16le'));
        return {status: 0, signal: null, stdout: '', stderr: ''};
      }
      if (name === 'icacls.exe') return {status: 0, signal: null, stdout: '', stderr: ''};
      return real.apply(this, arguments);
    };
    syncBuiltinESMExports();
    process.env.SystemRoot = 'C:\\Windows';
    const {newWorkParent, newRun, releaseWorkParent} = await core('s1/work-file-recovery.ts');
    const realPid = process.pid, realPlatform = process.platform;
    Object.defineProperty(process, 'platform', {value: 'win32'});
    if (a.pid !== undefined) Object.defineProperty(process, 'pid', {value: a.pid});
    const out = [];
    try {
      for (const kind of a.kinds ?? ['facts', 'work', 'entity', 'inspect']) {
        const parent = newWorkParent(kind), run = newRun(parent);
        out.push({kind, parent: path.basename(parent), run: path.basename(run), rootBytes: Buffer.byteLength(path.dirname(parent)), runPath: Buffer.byteLength(path.join(run, 'body'))});
        Object.defineProperty(process, 'platform', {value: realPlatform});
        fs.rmdirSync(run); releaseWorkParent(parent); fs.rmdirSync(parent);
        Object.defineProperty(process, 'platform', {value: 'win32'});
      }
    } finally { Object.defineProperty(process, 'platform', {value: realPlatform}); Object.defineProperty(process, 'pid', {value: realPid}); }
    return {names: out};
  },

  // R9, R14 (Linux and macOS): the flag words of every open during a work-file open, and the spawns and unlink attempts.
  async posix(a) {
    if (a.named) await import(pathToFileURL(path.join(repo, 'packages/core/test/support/named-work-file.mjs')).href);
    const opens = [], spawns = [];
    let unlinks = 0;
    const open = fs.openSync, unlink = fs.unlinkSync, spawn = cp.spawnSync;
    fs.openSync = function (p, flags) { opens.push({path: String(p), flags}); return open.apply(this, arguments); };
    fs.unlinkSync = function (p) {
      if (String(p).endsWith(path.sep + 'body')) { unlinks++; if (a.unlinkError) throw Object.assign(new Error('synthetic busy'), {code: a.unlinkError}); }
      return unlink.apply(this, arguments);
    };
    cp.spawnSync = function () { spawns.push([...arguments].slice(0, 2)); return spawn.apply(this, arguments); };
    syncBuiltinESMExports();
    const WorkFile = await workFile(a.cls);
    const obs = {};
    const work = new WorkFile(a.parent === undefined ? {} : {tempParent: a.parent});
    try { work.append(Buffer.from('posix')); } catch (e) { obs.error = describe(e); }
    try { work.close(); } catch (e) { obs.closeError = describe(e); }
    if (a.pass) { const {recoverWorkFiles} = await core('s1/work-file-recovery.ts'); recoverWorkFiles(a.pass, {}); }
    fs.openSync = open; fs.unlinkSync = unlink; cp.spawnSync = spawn; syncBuiltinESMExports();
    return {...obs, opens, spawns: spawns.length, unlinks, constants: {O_RDWR: fs.constants.O_RDWR, O_CREAT: fs.constants.O_CREAT, O_EXCL: fs.constants.O_EXCL, O_NOFOLLOW: fs.constants.O_NOFOLLOW, O_DIRECTORY: fs.constants.O_DIRECTORY}};
  },

  // Test 38: only System32's icacls.exe and whoami.exe are started, and recovery starts none.
  async spawns(a) {
    const calls = [];
    const real = cp.spawnSync;
    cp.spawnSync = function (file, argv, options) { calls.push({file: String(file), args: argv, shell: options?.shell ?? false, env: Object.keys(options?.env ?? {})}); return real.apply(this, arguments); };
    syncBuiltinESMExports();
    process.chdir(a.cwd);
    const WorkFile = await workFile('s1');
    const opens = [];
    for (let i = 0; i < (a.count ?? 2); i++) {
      const before = calls.length;
      const w = new WorkFile(a.parent === undefined ? {} : {tempParent: a.parent});
      try { w.append(Buffer.from('x')); } catch (e) { return {error: describe(e), calls: calls.map((c) => ({...c, result: undefined}))}; }
      w.close();
      opens.push(calls.slice(before).map((c) => path.basename(c.file).toLowerCase()));
    }
    const {recoverWorkFiles} = await core('s1/work-file-recovery.ts');
    const beforePass = calls.length;
    recoverWorkFiles(a.passParent, {});
    return {calls, opens, passCalls: calls.length - beforePass};
  },
};

const result = await scenarios[scenario](args);
process.stdout.write(JSON.stringify({...result, mutants: mutants ? {applied: [...mutants.applied].sort(), expected: mutants.expected.sort()} : undefined}) + '\n');
