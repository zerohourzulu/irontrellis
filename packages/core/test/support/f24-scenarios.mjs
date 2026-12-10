// f24 (SPEC-F24-06 section 4): the scenarios of the Windows rotation publication tests. A test runs one in its own process
// (support/f24-worker.mjs) when a contrast needs a source mutant, or in-process otherwise. Each returns what it observed: the
// refusal (code, reason, token, stage, system error), the files, identities and bytes, the helper children by mode, the witness
// statements and the operator records.
import {createHash} from 'node:crypto';
import cp from 'node:child_process';
import { spawnSyncBounded } from './bounded-child.mjs'; // MR-475 addendum: bounded, the hang named
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {syncBuiltinESMExports} from 'node:module';
import {startFakeWitness} from '../helpers/fake-witness.mjs';
import {setWindowsRotationSeamsForTests, setStoreCutHookForTests} from '#test-seams';
import {standIn, realIdLines, SID, OTHER_SID, MACHINE, COMPUTER} from './f24-standin.mjs';

const {createLocalOwner, openLocalOwner, createLocalDomain} = await import('../../src/owner.ts');
const {openHistoryStore} = await import('../../src/store.ts');
const {pendingRotationPathFor, readPendingRotation, rotationPublicationPath, rotationFencePath} = await import('../../src/rotation-pending.ts');
const {resetWitnessViews} = await import('../../src/witness-session.ts');
const wr = await import('../../src/windows-rotation.ts');
globalThis.__f24Platform = await import('../../src/platform.ts');

export const WIN = process.platform === 'win32';
const HERE = path.dirname(fileURLToPath(import.meta.url));
const sha = (b) => createHash('sha256').update(b).digest('hex');
const MADE = [];
/** A fresh folder under the run's temp folder, removed by cleanup() (the test file's after hook, or the worker before it prints). */
export const tmp = (prefix) => { const d = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), prefix))); MADE.push(d); return d; };
/** MR-453 item 5: whether this account can make a file symbolic link: true, or the error's code (EPERM: a Windows account
 * without the symlink privilege, such as a standard user without developer mode). The probe link is removed at once. */
export function canSymlink() {
  const dir = tmp('f24sym-'), link = path.join(dir, 'link');
  fs.writeFileSync(path.join(dir, 'target'), '');
  try { fs.symlinkSync(path.join(dir, 'target'), link); fs.unlinkSync(link); return true; }
  catch (error) { return error?.code ?? String(error); }
}
/** A folder a worker made and could not remove (it was ended at the test's guard), removed with the others. */
export const adopt = (dir) => { MADE.push(dir); };
export function cleanup() {
  for (const d of MADE.splice(0)) {
    try { fs.rmSync(d, {recursive: true, force: true, maxRetries: 20, retryDelay: 250}); } catch {
      // A file a test made read-only (Windows) cannot be removed: clear the attribute, then remove again.
      const walk = (p) => { try { const st = fs.lstatSync(p); fs.chmodSync(p, st.isDirectory() ? 0o700 : 0o600); if (st.isDirectory()) for (const n of fs.readdirSync(p)) walk(path.join(p, n)); } catch { /* gone */ } };
      walk(d);
      try { fs.rmSync(d, {recursive: true, force: true, maxRetries: 20, retryDelay: 250}); } catch { /* reported by the run's temp-folder guard */ }
    }
  }
}
export const errorView = (e) => e === undefined ? undefined : ({code: e.code, reason: e.detail?.reason, token: e.detail?.token, stage: e.detail?.stage, systemError: e.detail?.systemError,
  path: e.detail?.path, architecture: e.detail?.architecture, mayHaveCommitted: e.mayHaveCommitted ?? e.detail?.mayHaveCommitted, message: String(e.message ?? e), refusedBy: e.detail?.refusedBy, promptDeclined: e.detail?.promptDeclined, storeKey: e.detail?.storeKey,
  recordNotWritten: e.detail?.recordNotWritten, recordsFolderMissing: e.detail?.recordsFolderMissing, detail: e.detail});
const disposition = () => ({intentId: Math.random().toString(16).slice(2).padEnd(16, '0').slice(0, 16) + Date.now().toString(16).padStart(16, '0').slice(-16), path: 'owner rotate-key --reset-policy', reason: 'scheduled key change', noticeId: 'fixture/1', noticeSha256: '0x' + 'a'.repeat(64),
  intentAt: Date.now(), operator: {osUser: 'ops', uid: 501, host: 'fixture'}});

/** A holder (probe holder.js / holder.ps1) on target: node-r, node-r+ (sharing deletion, as libuv does), net-RWD (.NET sharing
 * deletion), net-RW (.NET without delete sharing; releaseAfterArmedMs: let go that long after an armed copy appears). */
export function startHolder(kind, target, {releaseAfterArmedMs, dir} = {}) {
  const ready = target + '.' + kind + '.' + process.pid + '.ready';
  let child;
  if (kind.startsWith('node-')) child = cp.spawn(process.execPath, [path.join(HERE, 'f24-holder.cjs'), target, kind.slice(5), ready], {stdio: ['pipe', 'ignore', 'ignore'], windowsHide: true});
  else child = cp.spawn(path.join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'),
    ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', path.join(HERE, 'f24-holder.ps1'), target, {R: 'Read', RW: 'ReadWrite', RWD: 'ReadWrite, Delete'}[kind.slice(4)], ready, releaseAfterArmedMs === undefined ? 'never' : String(releaseAfterArmedMs), dir ?? path.dirname(target)],
    {stdio: ['pipe', 'ignore', 'ignore'], windowsHide: true});
  const until = Date.now() + 30000;
  while (!fs.existsSync(ready) && Date.now() < until) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 25);
  if (!fs.existsSync(ready)) throw new Error('holder ' + kind + ' did not open ' + target);
  // MR-334 (harness): stop() also ends the process (a holder waiting for an armed copy does not read its standard input).
  return {child, stop: () => { try { child.stdin.end(); } catch { /* gone */ } try { child.kill(); } catch { /* gone */ } try { fs.unlinkSync(ready); } catch { /* gone */ } }};
}

/** The rotation scenario: a witnessed rotate-key --reset-policy (one signed disposition) against a local fake witness. */
export async function rotate(a0 = {}) {
  const a = {...a0, ...(a0.preset === undefined ? {} : PRESETS[a0.preset](a0))};
  const root = a.root ?? tmp('f24-');
  const sub = a.folder === undefined ? root : path.join(root, a.folder);
  fs.mkdirSync(sub, {recursive: true});
  const historyFile = path.join(sub, a.historyName ?? 'history.jsonl');
  const records = a.records ?? path.join(tmp('f24rec-'), 'operator-records');
  const privateTemp = path.join(root, '.temp');
  fs.mkdirSync(privateTemp, {recursive: true});
  const witness = await startFakeWitness({name: 'f24-' + process.pid + '-' + Math.random().toString(36).slice(2), seed: a.seed ?? 701});
  const out = {root, historyFile, recordsDir: records, children: {}, pauses: []};
  const holders = [];
  let vclock = 1_800_000_000_000;
  try {
    const options = {historyFile, domain: createLocalDomain(), owner: 'ops', controller: 'ops', now: Date.now, witness: {mode: 'sync', witnesses: [{url: witness.url, verifierKey: witness.verifierKey}]}};
    let owner;
    if (a.copiedFrom === 'ntfs') {
      // MR-411 (test 30): a history made on this machine's own disk (the temp folder, NTFS), its folder then copied to `sub` (a
      // stick, a share) and opened there, as an operator who moved a history would.
      const made = tmp('f24src-'), madeFile = path.join(made, path.basename(historyFile));
      const first = await createLocalOwner({...options, historyFile: madeFile}); await first.flush(); first.close();
      fs.cpSync(made, sub, {recursive: true});
      out.copied = fs.readdirSync(sub).sort();
      owner = openLocalOwner({...options});
    } else owner = await createLocalOwner({...options});
    await owner.flush();
    if (a.openAs !== undefined) { owner.close(); owner = openLocalOwner({...options, historyFile: path.join(sub, a.openAs)}); await owner.flush(); }
    if (a.waitBeforeRotateMs !== undefined) await new Promise((resolve) => setTimeout(resolve, a.waitBeforeRotateMs));
    const sys32 = (n) => path.join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', n);
    const fakeRoot = a.fakeSystemRoot === undefined ? undefined : (() => { const r = path.join(root, '.fakeroot'); fs.mkdirSync(path.join(r, 'System32'), {recursive: true});
      for (const n of ['icacls.exe', 'whoami.exe']) fs.copyFileSync(sys32(n), path.join(r, 'System32', n)); return r; })();
    const realRoot = process.env.SystemRoot;
    if (a.fakeSystemRoot === 'preparation') process.env.SystemRoot = fakeRoot;
    const mySid = () => cp.spawnSync(sys32('whoami.exe'), ['/user', '/fo', 'csv', '/nh'], {encoding: 'latin1'}).stdout.split(',').map((f) => f.trim().replace(/^"(.*)"$/, '$1')).find((f) => /^S-1-[0-9-]+$/.test(f));
    // Delete denied on the folder's children: the file's own Delete and the folder's Delete-child (either one grants it).
    if (a.denyDeleteChildren) { const me = mySid(); cp.spawnSync(sys32('icacls.exe'), [sub, '/deny', '*' + me + ':(OI)(IO)(DE)'], {encoding: 'latin1'}); cp.spawnSync(sys32('icacls.exe'), [sub, '/deny', '*' + me + ':(DC)'], {encoding: 'latin1'}); }
    if (a.explicitAce) cp.spawnSync(sys32('icacls.exe'), [historyFile, '/grant', '*S-1-5-32-545:(R)'], {encoding: 'latin1'});
    if (a.readOnly) fs.chmodSync(historyFile, 0o444);
    const held = a.heldReader ? fs.openSync(historyFile, 'r') : undefined;
    let observer, observerEnded;
    if (a.observer) {
      observer = cp.spawn(process.execPath, [path.join(HERE, 'f24-observer.cjs'), historyFile, path.join(root, '.observer.json'), path.join(root, '.observer.stop')], {stdio: 'ignore', windowsHide: true});
      // Astra's P7 review: the observer's end is watched from its start, so an early exit (or a failed start) is not missed by a
      // listener attached only after the rotations.
      observerEnded = new Promise((resolve) => { observer.once('exit', (code, signal) => resolve({code, signal})); observer.once('error', (error) => resolve({error})); });
    }
    const log = [];
    let seams;
    seams = {onChild: (mode, values) => { out.children[mode] = (out.children[mode] ?? 0) + 1; log.push({mode, keys: Object.keys(values).sort()});
        // MR-308 (audit M2): the covering the parent gives the check and publish children.
        if ((mode === 'check' || mode === 'publish') && values.IRX_COVER_ID !== undefined) out.lastCover = {id: values.IRX_COVER_ID, preparedAt: values.IRX_PREP_AT};
        // Test 11: PowerShell lost between preparation and publication (the check before arming finds no program).
        if (a.fakeSystemRoot === 'publication' && ((mode === 'check' && out.children.check === 2) || mode === 'publish')) process.env.SystemRoot = fakeRoot;
        a.onChild?.(mode, values, out); },
      // MR-339: why a record line was not written (closed reason), for the tests.
      onRecordRefused: (kind, reason) => { (out.recordRefused ??= []).push({kind, reason}); },
      records, zone: () => ({offset: '-08:00', name: 'Pacific Standard Time'}), ...(a.forgetCovering ? {forgetCovering: true} : {}), ...(a.arch === undefined ? {} : {arch: a.arch}), ...(a.release === undefined ? {} : {release: a.release})};
    if (a.injected) Object.assign(seams, {windows: true, release: a.release ?? '10.0.26200', arch: a.arch ?? 'x64', runner: standIn(a.standIn ?? {}, [], {recordsDir: records}), privateTemp: () => privateTemp, aclDiffers: () => a.aclDiffers === true,
      sleep: (ms) => { out.pauses.push(ms); vclock += ms; }, ...(a.virtualClock ? {clock: () => vclock} : {}), ...(a.tty === undefined ? {} : {tty: a.tty}),
      ...(a.promptPath ? {promptPath: true} : {}), ...(a.terminal ? {terminal: a.terminal} : {}), ...(a.requestLimitScale === undefined ? {} : {requestLimitScale: a.requestLimitScale}),
      ...(a.answers === undefined ? {} : {terminal: {write: (t) => { (out.prompts ??= []).push(t); }, read: async (limit) => {
        const v = a.answers.length > 1 ? a.answers.shift() : a.answers[0];
        if (v === 'HANG') return limit <= wr.WINDOWS_PROMPT_LIMIT_MS ? undefined : new Promise(() => {});
        if (typeof v === 'string' && v.startsWith('APPEND:')) { const other = openLocalOwner({...options}); const t0 = Date.now(); try { await other.createAgent({id: 'agent:second'}); out.secondAppend = {ok: true, ms: Date.now() - t0}; } catch (e) { out.secondAppend = {...errorView(e), ms: Date.now() - t0}; } finally { other.close(); } return v.slice(7); }
        return v === 'EOF' ? undefined : v; }}})});
    else Object.assign(seams, {approved: a.approved !== false});
    if (a.childMs !== undefined && a.injected) { const inner = seams.runner; seams.runner = (mode, values, fd, t) => { vclock += a.childMs; return inner(mode, values, fd, t); }; }
    // MR-388: what the product gives each request child: its own limit (IRX_REQ_LIMIT_MS), the backstop and the argument file's path.
    // argLeft: whether the argument file was still there at the store re-read that followed the request (where a late step can act).
    if (a.injected) { const inner = seams.runner; seams.runner = (mode, values, fd, t) => {
      if (mode === 'request') { (out.requests ??= []).push({limit: values.IRX_REQ_LIMIT_MS, backstop: t, argFile: values.IRX_ARG_FILE}); const r = inner(mode, values, fd, t); out.requests.at(-1).argAfterChild = values.IRX_ARG_FILE !== undefined && fs.existsSync(values.IRX_ARG_FILE); return r; }
      else if (mode === 'approval' && out.requests !== undefined && out.requests.at(-1).argLeft === undefined) { const f = out.requests.at(-1).argFile; out.requests.at(-1).argLeft = f !== undefined && fs.existsSync(f); }
      return inner(mode, values, fd, t); }; }
    setWindowsRotationSeamsForTests(seams);
    a.spy?.install();
    const base = fs.readFileSync(historyFile);
    { const bs = fs.statSync(historyFile, {bigint: true}); out.base = {sha: sha(base), bytes: base.length, ino: bs.ino.toString(), dev: bs.dev.toString()}; }
    a.before?.({root, sub, records, historyFile, out});
    // MR-230 N5: the record folder is made by the elevated approval step, never by a standard writer.
    if (a.noRecordsFolder !== true && fs.lstatSync(records, {throwIfNoEntry: false}) === undefined) fs.mkdirSync(records, {recursive: true});
    // MR-388 (Astra H2): the account's own record file is a directory: it cannot be read as a file.
    if (a.ownFileAsDirectory) fs.mkdirSync(path.join(records, SID + '.jsonl'), {recursive: true});
    // MR-227 M2: lines written into the record store as given (any field may be malformed on purpose).
    for (const {file: name, ...fields} of a.recordLines ?? []) {
      fs.mkdirSync(records, {recursive: true});
      fs.appendFileSync(path.join(records, name), JSON.stringify({version: 'irontrellis-operator-record/1', id: 'd'.repeat(32), zone: {offset: '-08:00', name: 'Pacific Standard Time'},
        machine: {id: MACHINE, name: COMPUTER}, scope: {path: fs.realpathSync.native(historyFile)}, body: {}, ...fields}) + '\n');
    }
    for (const h of a.holders ?? []) holders.push(startHolder(h.kind, h.target === 'history' ? historyFile : h.target, {...h, dir: sub}));
    setStoreCutHookForTests((name) => {
      // MR-301 (O, test 4): a rotation publishes a whole state, and its key-change checkpoint is appended after it; both are states
      // a reader may see, so the published one is recorded here (out.published) as well as the state after the call.
      if (name === 'rotation-publication-replaced' && a.observer) (out.published ??= []).push(sha(fs.readFileSync(historyFile)));
      if (name === 'rotation-publication-verified' && out.sealed === undefined) { const r = readPendingRotation(pendingRotationPathFor(historyFile)); out.sealed = r?.publication; }
      if (name === 'rotation-publication-armed' && a.alterCreationAtArmed) {
        const armed = path.join(sub, fs.readdirSync(sub).find((f) => f.endsWith('.armed')));
        out.altered = spawnSyncBounded(path.join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'), ['-NoProfile', '-NonInteractive', '-Command', "[IO.File]::SetCreationTimeUtc($env:F24_ARMED,[DateTime]::UtcNow.AddMinutes(-5))"], {env: {...process.env, F24_ARMED: armed}, stdio: 'ignore'}, 60_000).status;
      }
      a.cut?.(name, {historyFile, sub, out, holders});
    });
    const statements = () => witness.state.requests.filter((r) => r.startsWith('POST ') && r.endsWith('/key-events')).length;
    const before = statements();
    const started = Date.now();
    out.each = [];
    for (let n = 0; n < (a.rotations ?? 1); n += 1) {
      const t0 = Date.now(), c0 = {...out.children};
      let each;
      try { await owner.withDisposition(disposition(), () => owner.rotateOwnerKey({resetPolicy: true})); each = {ok: true}; } catch (e) { each = {error: errorView(e)}; }
      each.ms = Date.now() - t0;
      each.children = Object.fromEntries(Object.entries(out.children).map(([k, v]) => [k, v - (c0[k] ?? 0)]));
      out.each.push(each);
      if (n === 0) { if (each.ok) out.ok = true; else out.error = each.error; }
      out.states = out.states ?? [out.base.sha];
      out.states.push(sha(fs.readFileSync(historyFile)));
      a.between?.(n, out);
    }
    out.ms = out.each[0].ms;
    setStoreCutHookForTests(undefined);
    a.spy?.restore();
    process.env.SystemRoot = realRoot;
    if (held !== undefined) { out.heldRead = sha(fs.readFileSync(held)); fs.closeSync(held); }
    if (observer !== undefined) {
      fs.writeFileSync(path.join(root, '.observer.stop'), '');
      // Bounded: the observer polls its stop file; if it has not ended within 60 s it is killed and the scenario fails by name.
      let timer;
      const ended = await Promise.race([observerEnded, new Promise((resolve) => { timer = setTimeout(() => resolve(undefined), 60_000); })]);
      clearTimeout(timer);
      if (ended === undefined) { try { observer.kill(); } catch { /* gone */ } throw new Error('f24 observer did not end within 60 s of its stop file'); }
      out.observer = JSON.parse(fs.readFileSync(path.join(root, '.observer.json'), 'utf8'));
      const final = fs.readFileSync(historyFile);
      out.observer.notPrefix = out.observer.distinct.filter((d) => d.bytes > final.length || sha(final.subarray(0, d.bytes)) !== d.sha).length;
      // MR-227 L5: every content a reader saw is the history before the rotations or after one of them, never an in-between file.
      out.observer.notState = out.observer.distinct.filter((d) => !out.states.includes(d.sha) && !(out.published ?? []).includes(d.sha)).length;
      out.observer.publishedOnly = out.observer.distinct.filter((d) => !out.states.includes(d.sha) && (out.published ?? []).includes(d.sha)).length;
    }
    if (a.readOnly) fs.chmodSync(historyFile, 0o644);
    if (a.explicitAce) out.explicitAceKept = /BUILTIN\\Users:\(R\)/.test(cp.spawnSync(sys32('icacls.exe'), [historyFile], {encoding: 'latin1'}).stdout);
    if (a.denyDeleteChildren) cp.spawnSync(sys32('icacls.exe'), [sub, '/remove:d', '*' + mySid()], {encoding: 'latin1'});
    if (a.spy !== undefined) out.spyCalls = a.spy.calls;
    out.statements = statements() - before;
    out.log = log;
    Object.assign(out, observe(historyFile, sub, records));
    // MR-339 (test 13): the id verdict this process holds for the history the approval read opened: the file before the rotation
    // (null: no approval read gave id lines for it). A published rotation leaves a new file under the name, so its id is not used.
    { const v = globalThis.__f24Platform?.windowsIdVerdict?.(out.base.dev, out.base.ino); out.idVerdict = v === undefined ? null : {check: v.check}; }
    // MR-337 (test 97): an outside file planted by the 'plant-in-guard' mutant, and the outcome it recorded, read here, before the
    // worker's cleanup removes the folder.
    { let scopeReal = historyFile; try { scopeReal = fs.realpathSync.native(historyFile); } catch { /* gone */ }
      for (const [k, f] of [['outcome', scopeReal + '.plant-outcome'], ['planted', scopeReal + '.planted']]) if (fs.existsSync(f)) (out.plant ??= {})[k] = fs.readFileSync(f, 'utf8'); }
    if (a.then === 'write' || a.then === 'write-and-rerun') {
      try { await owner.createAgent({id: 'agent:after'}); out.write = {ok: true}; } catch (e) { out.write = errorView(e); }
    }
    for (const h of holders) h.stop();
    holders.length = 0;
    owner.close();
    a.after?.(out);
    if (a.then === 'rerun' || a.then === 'write-and-rerun') {
      a.beforeRerun?.({root, sub, records, historyFile, out});
      if (a.rerunStandIn !== undefined && a.injected) setWindowsRotationSeamsForTests({...seams, runner: standIn(a.rerunStandIn, [], {recordsDir: records})});
      const armedBefore = out.armed?.ino;
      const c0 = {...out.children};
      resetWitnessViews();
      const again = openLocalOwner({...options});
      const s0 = statements();
      try { await again.flush(); out.rerun = {ok: true}; } catch (e) { out.rerun = errorView(e); }
      out.rerunStatements = statements() - s0;
      // MR-227 H1: covered lines written at publication.
      out.coveredAtPublication = 0;
      try { for (const f of fs.readdirSync(records)) for (const l of fs.readFileSync(path.join(records, f), 'utf8').split('\n').filter(Boolean)) { try { const r = JSON.parse(l); if (r.kind === 'covered' && r.body?.stage === 'publication') out.coveredAtPublication += 1; } catch { /* not a line */ } } } catch { /* no folder */ }
      again.close();
      Object.assign(out, {after: observe(historyFile, sub, records)});
      out.rerun.sameArmedCopy = armedBefore !== undefined && out.after.history.ino === armedBefore;
      out.rerunChildren = Object.fromEntries(Object.entries(out.children).map(([k, v]) => [k, v - (c0[k] ?? 0)]));
    }
    if (a.then === 'reader') {
      const reader = openHistoryStore(historyFile, {inspect: true, witness: false});
      try { out.reader = {head: reader.head().position}; } catch (e) { out.reader = errorView(e); } finally { reader.close(); }
    }
    return out;
  } finally {
    for (const h of holders) h.stop();
    setStoreCutHookForTests(undefined);
    setWindowsRotationSeamsForTests(undefined);
    await witness.close();
  }
}

/** The files of a rotation's folder and the record store after the run. */
export function observe(historyFile, sub, records) {
  const pending = pendingRotationPathFor(historyFile);
  const record = readPendingRotation(pending);
  const s = fs.statSync(historyFile, {bigint: true});
  const bytes = fs.readFileSync(historyFile);
  const out = {history: {sha: sha(bytes), bytes: bytes.length, ino: s.ino.toString(), dev: s.dev.toString(), birthtimeNs: s.birthtimeNs.toString()},
    record: record === undefined ? undefined : {version: record.version, publication: record.publication, eventId: record.event.id, finalHead: record.finalHead},
    fence: fs.existsSync(rotationFencePath(historyFile)), listing: fs.readdirSync(sub).sort()};
  if (record !== undefined) {
    const withheld = rotationPublicationPath(pending, record.event.id);
    for (const [key, name] of [['withheld', withheld], ['armed', withheld + '.armed']]) {
      if (!fs.existsSync(name)) continue;
      const b = fs.readFileSync(name), st = fs.statSync(name, {bigint: true});
      out[key] = {firstByte: b[0], bytes: b.length, ino: st.ino.toString()};
    }
    out.matchesPublication = record.publication !== undefined && record.publication.inode === s.ino.toString() && record.publication.birthtimeNs === s.birthtimeNs.toString();
  }
  out.records = [];
  try { for (const f of fs.readdirSync(records)) for (const line of fs.readFileSync(path.join(records, f), 'utf8').split('\n').filter(Boolean)) out.records.push(JSON.parse(line)); } catch { /* none */ }
  out.recordKinds = out.records.map((r) => r.kind);
  return out;
}

/** The text a surface prints for an error (the CLI's own output step, LAYER-DESIGN-02). */
export async function cliText(engineError, argv = ['owner', 'rotate-key', '--history', 'h'], json = false) {
  const {writeCliError} = await import('../../../cli/src/error-output.ts');
  // The command's own copy of the library (the built package the CLI imports), so its instanceof test sees this error.
  const {IronTrellisError} = await import('@ramex-labs/irontrellis');
  // As the SDK passes it on (owner.ts translate): an IronTrellisError with the engine's code, message and detail.
  const error = engineError instanceof IronTrellisError ? engineError : new IronTrellisError(engineError.code, false, engineError.message, engineError.detail);
  let text = '';
  writeCliError(error, {argv, style: {strong: (x) => x, dim: (x) => x}, json, io: {stdout: (t) => { text += t; }, stderr: (t) => { text += t; }}, commandName: () => 'owner rotate-key'});
  return text;
}

/** Named callbacks for workers (their arguments are JSON). */
const ITRUNNER = 'S-1-5-21-111-222-333-1000';
const line = (kind, account, at, extra = {}) => JSON.stringify({version: 'irontrellis-operator-record/1', id: 'c'.repeat(32), kind, at, zone: {offset: '-08:00', name: 'Pacific Standard Time'},
  machine: {id: 'm', name: 'F24HOST'}, account, scope: {path: extra.scope}, body: extra.body ?? {}}) + '\n';
export const PRESETS = {
  // MR-227 M3: a link, a foreign file, a linked folder at the record store.
  plantRecordLink: () => ({before: ({records, root, out}) => {
    fs.mkdirSync(records, {recursive: true});
    const victim = path.join(root, 'victim.txt'); fs.writeFileSync(victim, 'victim\n'); out.victimBefore = sha(fs.readFileSync(victim));
    fs.symlinkSync(victim, path.join(records, SID + '.jsonl'));
  }, after: (out) => { out.victimAfter = sha(fs.readFileSync(path.join(out.root, 'victim.txt'))); }}),
  // MR-453 item 5: arm (a) for an account that cannot make a symbolic link (Windows without the symlink privilege: a standard
  // user, no developer mode; docs/PLATFORMS.md section 3). The record file is a hard link to the victim (the same file under a
  // second name, two links), which a standard user can make; the writer must not write to it either.
  plantRecordHardLink: () => ({before: ({records, root, out}) => {
    fs.mkdirSync(records, {recursive: true});
    const victim = path.join(root, 'victim.txt'); fs.writeFileSync(victim, 'victim\n'); out.victimBefore = sha(fs.readFileSync(victim));
    fs.linkSync(victim, path.join(records, SID + '.jsonl'));
  }, after: (out) => { out.victimAfter = sha(fs.readFileSync(path.join(out.root, 'victim.txt'))); }}),
  plantRecordFile: () => ({before: ({records, out}) => {
    fs.mkdirSync(records, {recursive: true});
    const p = path.join(records, SID + '.jsonl'); fs.writeFileSync(p, ''); out.plantedBefore = sha(fs.readFileSync(p));
  }, after: (out) => { out.plantedAfter = sha(fs.readFileSync(path.join(out.recordsDir, SID + '.jsonl'))); }}),
  plantRecordFolderLink: () => ({before: ({records, root, out}) => {
    const target = path.join(root, 'elsewhere'); fs.mkdirSync(target); fs.mkdirSync(path.dirname(records), {recursive: true});
    fs.symlinkSync(target, records, 'junction'); out.target = target;
  }, after: (out) => { out.targetListing = fs.readdirSync(out.target); }}),
  // Test 45: itrunner's refused line, read by itother (the stand-in reports the file's owner as itrunner).
  handover: (a) => ({standIn: {approval: {me: {sid: '${OTHER}', name: 'F24HOST\\itother'}, records: [], files: [{name: ITRUNNER + '.jsonl', owner: ITRUNNER + '|F24HOST\\itrunner'}]}},
    before: ({records, historyFile}) => {
      fs.mkdirSync(records, {recursive: true});
      const account = a.lineNames === 'other' ? {sid: '${OTHER}', name: 'F24HOST\\itother'} : {sid: ITRUNNER, name: 'F24HOST\\itrunner'};
      fs.writeFileSync(path.join(records, ITRUNNER + '.jsonl'), line('refused', account, '2026-11-30T02:50:11.000Z', {scope: fs.realpathSync.native(historyFile), body: {stage: 'preparation'}}));
    }}),
  // Test 48: an approved-always line in this account's own record file.
  plantedLine: () => ({before: ({records, historyFile}) => {
    fs.mkdirSync(records, {recursive: true});
    fs.writeFileSync(path.join(records, '${SID}.jsonl'), line('approved-always', {sid: '${SID}', name: 'F24HOST\\op'}, new Date().toISOString(), {scope: fs.realpathSync.native(historyFile), body: {approvalId: 'd'.repeat(32)}}));
  }}),
  // Test 48 on Windows: an approval-shaped value under HKCU, one under the per-user virtual store, and a file beside the history.
  // MR-365 (finding): since MR-308 (1e4eea3d) an approval must carry the history's binding (vol64 + dir, approvalBound); the planted
  // value lacked it, so the reads-user-hive contrast never ran the helper and test 48's Windows half was vacuous. The planted value
  // now carries the binding a real approval of this history has, so only the hive it sits in makes it count or not. Its key name is
  // the helper's KeyName: the path as it is, case kept (MR-308 M4; a lower-cased name is a key the helper never opens).
  plantedUserHive: () => ({before: ({historyFile, out}) => {
    const scope = fs.realpathSync.native(historyFile);
    out.plantedBinding = {vol64: vol64Of(historyFile), dir: fs.statSync(path.dirname(scope), {bigint: true}).ino.toString()};
    const ps = path.join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
    const script = "$me=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value; $o=''; foreach($x in [Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($me+[char]10+$env:F24_SCOPE))){ $o+=$x.ToString('x2') }; " +
      "$mg=[string]([Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine','Registry64')).OpenSubKey('SOFTWARE\\Microsoft\\Cryptography').GetValue('MachineGuid'); " +
      "foreach($base in @('Software\\IronTrellis\\WindowsHelper\\Approvals','Software\\Classes\\VirtualStore\\MACHINE\\SOFTWARE\\IronTrellis\\WindowsHelper\\Approvals')){ $k=[Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($base+'\\'+$o); " +
      "$v=@{version='1';id=('9'*32);kind='always';account=$me;accountName='planted';path=$env:F24_SCOPE;machine=$mg;computer=[Environment]::MachineName;helper=$env:F24_SHA;approver='planted';approverSid=$me;method='already elevated';at='1';itVersion='x';audit='unknown';auditAt='0';vol64=$env:F24_VOL64;dir=$env:F24_DIR}; foreach($n in $v.Keys){ $k.SetValue($n,[string]$v[$n]) } }";
    out.planted = spawnSyncBounded(ps, ['-NoProfile', '-NonInteractive', '-Command', script], {env: {...process.env, F24_SCOPE: scope, F24_SHA: wr.WINDOWS_ROTATION_HELPER_SHA256, F24_VOL64: out.plantedBinding.vol64, F24_DIR: out.plantedBinding.dir}, encoding: 'utf8'}, 60_000).status;
    fs.writeFileSync(historyFile + '.windows-helper-approval.json', JSON.stringify({kind: 'always', approver: 'planted'}));
  }, after: () => {
    const ps = path.join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
    spawnSyncBounded(ps, ['-NoProfile', '-NonInteractive', '-Command', "foreach($p in @('Software\\IronTrellis','Software\\Classes\\VirtualStore\\MACHINE\\SOFTWARE\\IronTrellis')){ try{ [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($p,$false) }catch{} }"], {stdio: 'ignore'}, 60_000);
  }}),
  // Test 50: a one-time approval for the history as it is at the rotation (expiredDays: read that many days later).
  onceRecord: (a) => {
    const spec = {approval: {records: []}};
    return {standIn: spec, before: ({historyFile}) => {
      const s = fs.statSync(historyFile, {bigint: true});
      const later = Date.now() + (a.expiredDays ?? 0) * 86400000;
      spec.approval = {me: {now: later}, records: [{kind: 'once', vol: s.dev.toString(), fid: s.ino.toString(), at: String(Date.now()), expires: String(Date.now() + 7 * 86400000)}]};
    }};
  },
  // Test 53: a covered line with another event id (left by an earlier rotation) in place of this rotation's.
  staleCovered: (a) => ({standIn: {publish: [2200032]}, then: 'rerun', rerunStandIn: a.rerunStandIn ?? {}, forgetCovering: true, beforeRerun: ({records, historyFile, out}) => {
    for (const f of fs.readdirSync(records)) {
      const p = path.join(records, f);
      fs.writeFileSync(p, fs.readFileSync(p, 'utf8').split('\n').filter(Boolean).map((l) => { const r = JSON.parse(l); if (r.kind === 'covered') r.body.eventId = 'another-rotation'; return JSON.stringify(r); }).join('\n') + '\n');
    }
    // MR-308 (audit M2): a forged, newer 'covered' line for THIS rotation's event, naming another approval id and a preparation
    // time of 1 (before any revoke). The line is account-written: it must change nothing.
    if (a.forgeCovered) {
      const eventId = readPendingRotation(pendingRotationPathFor(historyFile)).event.id;
      const file = fs.readdirSync(records).find((n) => n.endsWith('.jsonl'));
      fs.appendFileSync(path.join(records, file), JSON.stringify({version: 'irontrellis-operator-record/1', id: 'f'.repeat(32), kind: 'covered', at: new Date(Date.now() + 60000).toISOString(),
        zone: {offset: '-08:00', name: 'Pacific Standard Time'}, machine: {id: MACHINE, name: COMPUTER}, scope: {path: fs.realpathSync.native(historyFile)},
        body: {approvalId: 'f'.repeat(32), eventId, preparedAt: 1, stage: 'preparation'}}) + '\n');
      out.forgedEventId = eventId;
    }
  }}),
  // Test 65: an unknown kind, a line with unknown fields, a malformed line and a valid refused line in one file.
  mixedLines: () => ({standIn: {approval: {records: [], files: [{name: SID + '.jsonl', owner: SID + '|F24HOST\\op'}]}}, before: ({records, historyFile}) => {
    const scope = fs.realpathSync.native(historyFile);
    fs.mkdirSync(records, {recursive: true});
    const ok = JSON.parse(line('refused', {sid: SID, name: 'F24HOST\\op'}, '2026-11-30T02:50:11.000Z', {scope}));
    fs.writeFileSync(path.join(records, SID + '.jsonl'), [
      JSON.stringify({...ok, id: '1'.repeat(32), kind: 'briefing-cursor', at: '2026-11-30T02:40:00.000Z', body: {head: 3}}),
      JSON.stringify({...ok, id: '2'.repeat(32), at: '2026-11-30T02:45:00.000Z', f25: {acknowledged: true}}),
      '{"version": "irontrellis-operator-record/1", "kind": ',
      JSON.stringify(ok)].join('\n') + '\n');
  }, after: (out) => {
    // MR-365: on Windows the reader trusts a file only through the helper's facts for it (MR-308 M3: vol, ino, check 0); an empty
    // note has none, so the file was skipped and nothing was counted. The read-back gives the facts of the file as it is.
    const file = path.join(out.recordsDir, SID + '.jsonl'), s = fs.statSync(file, {bigint: true});
    const read = {...wr.parseApprovalNote(''), files: [{name: SID + '.jsonl', ownerSid: SID, ownerName: 'F24HOST\\op', reparse: false, vol: s.dev.toString(), ino: s.ino.toString(), check: '0'}]};
    const {lines, malformed} = wr.readOperatorRecords(read, out.historyFile);
    out.readBack = {malformed, kinds: lines.map((l) => l.line.kind), unknownFieldKept: lines.some((l) => l.line.f25 !== undefined && l.line.kind === 'refused')};
  }}),
  // Test 53: the approval revoked after the witnesses accepted and before the publication (and route (b): a fresh process).
  revokeAfterDelivery: (a) => {
    const spec = {approval: 'valid', publish: a.firstPublish ?? ['rename']};
    return {standIn: spec, onChild: (mode, values, out) => {
      if (mode === 'check' && (out.children.check ?? 0) === 1) spec.approval = {records: [{tomb: String(Date.now()), tombBy: 'F24HOST\\admin'}]};
    }};
  },

  // Test 18: another file is put at the history's name just before the publish child starts.
  swapBeforePublish: () => ({onChild: (mode, values, out) => {
    if (mode !== 'publish' || out.swapped) return;
    out.swapped = true;
    const name = values.IRX_SCOPE, other = name + '.other';
    fs.copyFileSync(name, other);
    fs.renameSync(name, name + '.aside');
    fs.renameSync(other, name);
    out.otherSha = sha(fs.readFileSync(name));
  }}),
  // Test 8: a holder without delete sharing on the armed copy, from the moment it is armed.
  holdArmed: () => ({cut: (name, ctx) => {
    if (name !== 'rotation-publication-armed') return;
    const armed = fs.readdirSync(ctx.sub).find((f) => f.endsWith('.armed'));
    ctx.holders.push(startHolder('net-RW', path.join(ctx.sub, armed), {dir: ctx.sub}));
  }}),
  // Test 37: every fsyncSync call after the publish child, with the identity of its descriptor, and the first open after it.
  fsyncSpy: () => {
    const calls = [];
    const real = fs.fsyncSync, realOpen = fs.openSync;
    let armed = false;
    return {spy: {install: () => {
      fs.fsyncSync = (fd) => { if (armed) { const s = fs.fstatSync(fd, {bigint: true}); calls.push({kind: 'fsync', ino: s.ino.toString()}); } return real(fd); };
      fs.openSync = (...args) => { const fd = realOpen(...args); if (armed) calls.push({kind: 'open', path: String(args[0])}); return fd; };
      syncBuiltinESMExports();
    }, restore: () => { fs.fsyncSync = real; fs.openSync = realOpen; syncBuiltinESMExports(); }, calls},
    onChild: (mode, values, out) => { if (mode === 'publish') { armed = true; out.fsyncCalls = calls; } }};
  },
  // MR-351 row 21: the flush of the history's descriptor right after the publish child (the armed copy's, now the history's) fails
  // once with EIO. flushTarget is the armed copy's id; flushFailed says the failure was injected.
  fsyncFail: () => {
    const real = fs.fsyncSync;
    let target, failed = false;
    return {spy: {install: () => {
      fs.fsyncSync = (fd) => {
        if (!failed && target !== undefined && fs.fstatSync(fd, {bigint: true}).ino.toString() === target) { failed = true; throw Object.assign(new Error('EIO: i/o error, fsync'), {code: 'EIO', errno: -5, syscall: 'fsync'}); }
        return real(fd);
      };
      syncBuiltinESMExports();
    }, restore: () => { fs.fsyncSync = real; syncBuiltinESMExports(); }, calls: []},
    onChild: (mode, values, out) => { if (mode === 'publish' && target === undefined) { target = fs.statSync(values.IRX_ARMED, {bigint: true}).ino.toString(); out.flushTarget = target; } },
    after: (out) => { out.flushFailed = failed; }};
  },
  // Test 12: every spawnSync call of the rotation (program, arguments, working folder, environment names).
  spawnSpy: () => {
    const calls = [];
    const real = cp.spawnSync;
    return {spy: {install: () => { cp.spawnSync = (file, args, options) => { const call = {file: String(file), args: [...(args ?? [])].map(String), cwd: options?.cwd, shell: options?.shell, env: Object.keys(options?.env ?? {}).sort(), temp: options?.env?.TEMP}; calls.push(call); const r = real(file, args, options); call.status = r.status; return r; }; syncBuiltinESMExports(); },
      restore: () => { cp.spawnSync = real; syncBuiltinESMExports(); }, calls}, spawnCalls: calls};
  },
};

/** Tests 23, 25, 34: a writer process killed at a store cut, then a fresh open (reopen) and the next owner process (resume). */
export async function killed(a = {}) {
  const root = tmp('f24k-');
  const historyFile = path.join(root, 'history.jsonl'), records = path.join(root, '.records');
  fs.mkdirSync(records, {recursive: true}); // MR-230 N5: made by the elevated step
  const witness = await startFakeWitness({name: 'f24k-' + process.pid + '-' + Math.random().toString(36).slice(2), seed: 709});
  try {
    const options = {historyFile, domain: createLocalDomain(), owner: 'ops', controller: 'ops', now: Date.now, witness: {mode: 'sync', witnesses: [{url: witness.url, verifierKey: witness.verifierKey}]}};
    const owner = await createLocalOwner({...options});
    await owner.flush(); owner.close();
    const base = {ino: fs.statSync(historyFile, {bigint: true}).ino.toString(), sha: sha(fs.readFileSync(historyFile))};
    const env = {...process.env}; delete env.NODE_TEST_CONTEXT;
    // Started asynchronously: the fake witness answers from this process's event loop (a spawnSync would block it).
    const child = await new Promise((resolve) => {
      const c = cp.spawn(process.execPath, ['--conditions=irontrellis-test', path.join(HERE, 'f24-kill-child.mjs'), JSON.stringify({historyFile, records, url: witness.url, verifierKey: witness.verifierKey, domain: options.domain, killAt: a.killAt})],
        {env, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true});
      let stdout = '', stderr = '';
      c.stdout.on('data', (d) => { stdout += d; }); c.stderr.on('data', (d) => { stderr += d; });
      const timer = setTimeout(() => c.kill(), 600000);
      c.on('close', () => { clearTimeout(timer); resolve({stdout, stderr}); });
    });
    const out = {base, killed: /CUT /.test(child.stdout), childOut: child.stdout.slice(-500) + child.stderr.slice(-1500)};
    const record = readPendingRotation(pendingRotationPathFor(historyFile));
    out.sealed = record?.publication;
    out.atKill = {nameExists: fs.existsSync(historyFile), historyIsOriginal: fs.existsSync(historyFile) && fs.statSync(historyFile, {bigint: true}).ino.toString() === base.ino};
    if (!out.atKill.nameExists) return out;
    setWindowsRotationSeamsForTests({approved: true, records, forgetCovering: true});
    try {
      const reader = openHistoryStore(historyFile, {inspect: true, witness: false});
      try { reader.state(); out.reopen = {}; } finally { reader.close(); }
    } catch (e) { out.reopen = {error: errorView(e)}; }
    resetWitnessViews();
    let again;
    try { again = openLocalOwner({...options, domain: options.domain}); await again.flush(); out.resumed = {ok: true}; } catch (e) { out.resumed = {error: errorView(e)}; } finally { again?.close(); }
    out.resumed = {...out.resumed, ...observe(historyFile, root, records)};
    return out;
  } finally { setWindowsRotationSeamsForTests(undefined); await witness.close(); }
}
/** Tests 36, 54: doctor's Windows findings for a fresh history. */
export async function doctor(a = {}) {
  const root = tmp('f24d-');
  const historyFile = path.join(root, 'history.jsonl');
  const owner = await createLocalOwner({historyFile, domain: createLocalDomain(), owner: 'ops', controller: 'ops', now: Date.now});
  await owner.flush(); owner.close();
  const children = {};
  const seams = {onChild: (mode) => { children[mode] = (children[mode] ?? 0) + 1; }, records: path.join(root, '.records')};
  fs.mkdirSync(seams.records, {recursive: true}); // MR-230 N5: made by the elevated step
  if (a.plantRecordFile) fs.writeFileSync(path.join(seams.records, SID + '.jsonl'), '');
  if (a.injected) Object.assign(seams, {windows: true, release: '10.0.26200', arch: 'x64', runner: standIn(a.standIn ?? {}, [], {recordsDir: seams.records}), privateTemp: () => { fs.mkdirSync(path.join(root, '.temp'), {recursive: true}); return path.join(root, '.temp'); },
    ...(a.audit === undefined ? {} : {})});
  else Object.assign(seams, {approved: a.approved !== false});
  setWindowsRotationSeamsForTests(seams);
  try { return {findings: wr.windowsDoctorFindings(historyFile), children}; } finally { setWindowsRotationSeamsForTests(undefined); }
}
export const EXTRA_DOCTOR = async (a) => (await doctor(a)).findings;

/** Test 51: windows revoke-helper (or approve-helper) with the approval step and the store reads given by the stand-in. */
export async function approveScenario(a = {}) {
  const root = tmp('f24a-');
  const historyFile = path.join(root, 'history.jsonl'), records = path.join(root, '.records');
  const owner = await createLocalOwner({historyFile, domain: createLocalDomain(), owner: 'ops', controller: 'ops', now: Date.now});
  await owner.flush(); owner.close();
  // MR-230 N5: made by the elevated step. MR-462: noRecordsFolder leaves it absent (the step made none); plantRecordDir puts a
  // folder at this account's record file name (a blocked file).
  if (a.noRecordsFolder !== true) fs.mkdirSync(records, {recursive: true});
  if (a.plantRecordDir === true) fs.mkdirSync(path.join(records, SID + '.jsonl'), {recursive: true});
  fs.mkdirSync(path.join(root, '.temp'), {recursive: true});
  const after = a.kind === 'revoke' ? {records: [{tomb: String(Date.now() + 60000), tombBy: 'F24HOST\\admin', tombBySid: 'S-1-5-32-544', tombMethod: 'already elevated'}]} : {records: [{at: String(Date.now() + 60000)}]};
  const children = {};
  const log = [];
  setWindowsRotationSeamsForTests({windows: true, release: '10.0.26200', arch: 'x64', records, privateTemp: () => path.join(root, '.temp'), onChild: (mode) => { children[mode] = (children[mode] ?? 0) + 1; },
    runner: standIn(a.standIn ?? {approval: [{records: [{}]}, after], step: [a.step ?? 0]}, log, {recordsDir: records})});
  try { const result = wr.windowsApproveHelper(historyFile, {kind: a.kind ?? 'always', ...(a.account === undefined ? {} : {account: a.account})}); return {result, children, log, ...observe(historyFile, root, records)}; } finally { setWindowsRotationSeamsForTests(undefined); }
}
/** MR-227 M1: approveScenario with the stand-in and --account given. */
export const approve = (a = {}) => approveScenario(a);
/** MR-301 (3): the history's full volume serial as the REAL helper's approval-mode id check reads it (the B2 check), for the
 * tests that start the helper directly; never a value made up by the test. */
async function realVol64(platform, file) {
  const {realIdLines} = await import('./f24-standin.mjs');
  globalThis.__f24Platform ??= platform;
  const fromHex = (h) => Buffer.from(h, 'hex').toString('utf8');
  for (const l of realIdLines({IRX_SCOPE: file, IRX_SCOPE_OPEN: path.toNamespacedPath(file), IRX_HELPER_SHA: wr.WINDOWS_ROTATION_HELPER_SHA256}).split('\n')) {
    const [, k, v] = l.split(' ');
    if (k !== undefined && fromHex(k) === 'vol64') return fromHex(v);
  }
  throw new Error('the real helper gave no vol64 for ' + file);
}

/** realVol64 without the await (scenario hooks are synchronous); the real helper's B2 read. */
function vol64Of(file) {
  const fromHex = (h) => Buffer.from(h, 'hex').toString('utf8');
  for (const l of realIdLines({IRX_SCOPE: file, IRX_SCOPE_OPEN: path.toNamespacedPath(file), IRX_HELPER_SHA: wr.WINDOWS_ROTATION_HELPER_SHA256}).split('\n')) {
    const [, k, v] = l.split(' ');
    if (k !== undefined && fromHex(k) === 'vol64') return fromHex(v);
  }
  throw new Error('the real helper gave no vol64 for ' + file);
}
/** Test 52: the real helper text started directly in check and publish modes, with no approval and no covering id. */
export async function helperDirect() {
  const platform = await import('../../src/platform.ts');
  const root = tmp('f24h-');
  const hist = path.join(root, 'history.jsonl'), armedName = path.join(root, '.rotation.pending.json.publish-' + '0'.repeat(64) + '.armed');
  fs.writeFileSync(hist, 'original\n'); fs.writeFileSync(armedName, 'original\ncopy\n');
  const temp = path.join(root, '.temp'); fs.mkdirSync(temp);
  const h = fs.statSync(hist, {bigint: true}), a = fs.statSync(armedName, {bigint: true}), d = fs.statSync(root, {bigint: true});
  const values = {IRX_HIST: path.toNamespacedPath(hist), IRX_DIR: path.toNamespacedPath(root), IRX_BASE: 'history.jsonl', IRX_SCOPE: hist, IRX_PID: String(process.pid),
    IRX_HIST_VOL: h.dev.toString(), IRX_HIST_ID: h.ino.toString(), IRX_DIR_VOL: d.dev.toString(), IRX_DIR_ID: d.ino.toString(), IRX_HELPER_SHA: wr.WINDOWS_ROTATION_HELPER_SHA256,
    IRX_VOL64: await realVol64(platform, hist)};
  const check = platform.runWindowsHelper(platform.WINDOWS_ROTATION_HELPER_TEXT, {...values, IRX_MODE: 'check'}, temp);
  const trialFiles = fs.readdirSync(root).filter((f) => f.includes('.trial-')).length;
  const publish = platform.runWindowsHelper(platform.WINDOWS_ROTATION_HELPER_TEXT, {...values, IRX_MODE: 'publish', IRX_ARMED: path.toNamespacedPath(armedName), IRX_ARMED_VOL: a.dev.toString(), IRX_ARMED_ID: a.ino.toString(),
    IRX_SEALED_CRE: (a.birthtimeNs / 100n + 116444736000000000n).toString()}, temp);
  const h2 = fs.statSync(hist, {bigint: true});
  return {check, publish, trialFiles, historySame: h2.ino === h.ino && fs.readFileSync(hist, 'utf8') === 'original\n', armedSame: fs.existsSync(armedName)};
}

/** Test 63 on Windows: approve-helper with the real approval step, from this (non-administrator) ssh session. */
export async function approveReal() {
  const root = tmp('f24r-');
  const historyFile = path.join(root, 'history.jsonl');
  const owner = await createLocalOwner({historyFile, domain: createLocalDomain(), owner: 'ops', controller: 'ops', now: Date.now});
  await owner.flush(); owner.close();
  setWindowsRotationSeamsForTests({records: path.join(root, '.records')});
  try { return {result: wr.windowsApproveHelper(historyFile, {kind: 'always'})}; } finally { setWindowsRotationSeamsForTests(undefined); }
}
export async function help() {
  const {mainHelp} = await import('../../../cli/src/cli.ts');
  const {style} = await import('../../../cli/src/output.ts');
  return {help: mainHelp(style(undefined, false))};
}
export async function auditLines() { return {lines: {off: wr.auditLine({records: [{audit: 'off', auditAt: '0'}]})}}; }

/** Test 31: the helper's check in a folder where this account is denied Delete on the children (the folder's Delete-child and
 * the files' own Delete), run directly: the store's own writer lock and side files need Delete in the folder too, so a whole
 * rotation cannot reach the check there. The helper's gate is replaced as in the other real-Windows publication tests. */
export async function helperCheckDenied() {
  const platform = await import('../../src/platform.ts');
  const root = tmp('f24d-');
  const hist = path.join(root, 'history.jsonl');
  fs.writeFileSync(hist, 'original\n');
  const temp = tmp('f24t-');
  const vol64 = await realVol64(platform, hist); // read before the Delete denial below
  const sys32 = (n) => path.join(process.env.SystemRoot, 'System32', n);
  const me = cp.spawnSync(sys32('whoami.exe'), ['/user', '/fo', 'csv', '/nh'], {encoding: 'latin1'}).stdout.split(',').map((f) => f.trim().replace(/^"(.*)"$/, '$1')).find((f) => /^S-1-[0-9-]+$/.test(f));
  // MR-351 row 15: the setup is verified, not assumed: both icacls calls succeed, and the denial is in force for a file made in the
  // folder after it (what the trial makes): this account can no longer delete it (Delete on it and Delete-child on the folder denied).
  const setup = {icacls: [cp.spawnSync(sys32('icacls.exe'), [root, '/deny', '*' + me + ':(OI)(IO)(DE)'], {encoding: 'latin1'}).status,
    cp.spawnSync(sys32('icacls.exe'), [root, '/deny', '*' + me + ':(DC)'], {encoding: 'latin1'}).status], fresh: deniedDelete(path.join(root, 'f24-deny-probe')), me};
  try {
    const h = fs.statSync(hist, {bigint: true}), d = fs.statSync(root, {bigint: true});
    const values = {IRX_MODE: 'check', IRX_HIST: path.toNamespacedPath(hist), IRX_DIR: path.toNamespacedPath(root), IRX_BASE: 'history.jsonl', IRX_SCOPE: hist, IRX_PID: String(process.pid),
      IRX_HIST_VOL: h.dev.toString(), IRX_HIST_ID: h.ino.toString(), IRX_DIR_VOL: d.dev.toString(), IRX_DIR_ID: d.ino.toString(), IRX_HELPER_SHA: wr.WINDOWS_ROTATION_HELPER_SHA256, IRX_VOL64: vol64};
    const run = platform.runWindowsHelper(platform.WINDOWS_ROTATION_HELPER_TEXT.replace('if($g -eq 0){ Q 28 0 }', 'if($g -eq 0){ $g=1 }'), values, temp);
    return {status: run.status, trialFiles: fs.readdirSync(root).filter((f) => f.includes('.trial-')).length, setup};
  } finally { cp.spawnSync(sys32('icacls.exe'), [root, '/remove:d', '*' + me], {encoding: 'latin1'}); fs.rmSync(path.join(root, 'f24-deny-probe'), {force: true}); }
}

/** MR-337 (test 31, publish mode): the helper's publish run directly, with Delete denied on the history only (its own Delete and
 * the folder's Delete-child), so the armed copy still opens and the guard's own open (DELETE, no delete sharing) is what Windows
 * refuses: class 26 (access) with Windows error 5, as the rename reports it. The helper's gate is replaced as in the check case. */
export async function helperPublishDenied() {
  const platform = await import('../../src/platform.ts');
  const root = tmp('f24p-');
  const hist = path.join(root, 'history.jsonl'), armed = path.join(root, 'history.jsonl.armed-copy');
  fs.writeFileSync(hist, 'original\n'); fs.writeFileSync(armed, 'armed\n');
  const temp = tmp('f24t-');
  const vol64 = await realVol64(platform, hist);
  const sys32 = (n) => path.join(process.env.SystemRoot, 'System32', n);
  const me = cp.spawnSync(sys32('whoami.exe'), ['/user', '/fo', 'csv', '/nh'], {encoding: 'latin1'}).stdout.split(',').map((f) => f.trim().replace(/^"(.*)"$/, '$1')).find((f) => /^S-1-[0-9-]+$/.test(f));
  const h = fs.statSync(hist, {bigint: true}), d = fs.statSync(root, {bigint: true}), a = fs.statSync(armed, {bigint: true});
  // MR-351 row 15: verified as in helperCheckDenied (both icacls calls succeed; the history can no longer be renamed away).
  const setup = {icacls: [cp.spawnSync(sys32('icacls.exe'), [hist, '/deny', '*' + me + ':(DE)'], {encoding: 'latin1'}).status,
    cp.spawnSync(sys32('icacls.exe'), [root, '/deny', '*' + me + ':(DC)'], {encoding: 'latin1'}).status], rename: deniedRename(hist), me};
  try {
    const values = {IRX_MODE: 'publish', IRX_HIST: path.toNamespacedPath(hist), IRX_DIR: path.toNamespacedPath(root), IRX_BASE: 'history.jsonl', IRX_SCOPE: hist, IRX_PID: String(process.pid),
      IRX_HIST_VOL: h.dev.toString(), IRX_HIST_ID: h.ino.toString(), IRX_DIR_VOL: d.dev.toString(), IRX_DIR_ID: d.ino.toString(), IRX_HELPER_SHA: wr.WINDOWS_ROTATION_HELPER_SHA256, IRX_VOL64: vol64,
      IRX_ARMED: path.toNamespacedPath(armed), IRX_ARMED_VOL: a.dev.toString(), IRX_ARMED_ID: a.ino.toString(),
      // The armed copy's creation time as the helper reads it (FILETIME: 100 ns units since 1601).
      IRX_SEALED_CRE: (a.birthtimeNs / 100n + 116444736000000000n).toString()};
    const run = platform.runWindowsHelper(platform.WINDOWS_ROTATION_HELPER_TEXT.replace('if($g -eq 0){ Q 28 0 }', 'if($g -eq 0){ $g=1 }'), values, temp);
    return {status: run.status, history: fs.readFileSync(hist, 'utf8'), armedThere: fs.existsSync(armed), setup};
  } finally {
    cp.spawnSync(sys32('icacls.exe'), [root, '/remove:d', '*' + me], {encoding: 'latin1'});
    cp.spawnSync(sys32('icacls.exe'), [hist, '/remove:d', '*' + me], {encoding: 'latin1'});
  }
}

/** MR-351 row 15: a new file made at 'file' in a folder with Delete denied on its children: the code of the refused delete, or
 * 'allowed' (then the denial is not in force). The file is removed by the caller once the denial is lifted. */
function deniedDelete(file) {
  fs.writeFileSync(file, 'probe\n');
  try { fs.unlinkSync(file); } catch (e) { return e.code ?? String(e); }
  return 'allowed';
}
/** MR-351 row 15: whether this account can still rename 'file' away (and back): the code of the refusal, or 'allowed'. */
function deniedRename(file) {
  try { fs.renameSync(file, file + '.f24-deny-probe'); } catch (e) { return e.code ?? String(e); }
  fs.renameSync(file + '.f24-deny-probe', file);
  return 'allowed';
}

/** The values of a direct check or publish run of the real helper on 'hist' in 'root', with 'armed' as the prepared copy. */
function directValues(root, hist, armed, vol64) {
  const h = fs.statSync(hist, {bigint: true}), d = fs.statSync(root, {bigint: true}), a = fs.statSync(armed, {bigint: true});
  return {
    check: {IRX_MODE: 'check', IRX_HIST: path.toNamespacedPath(hist), IRX_DIR: path.toNamespacedPath(root), IRX_BASE: path.basename(hist), IRX_SCOPE: hist, IRX_PID: String(process.pid),
      IRX_HIST_VOL: h.dev.toString(), IRX_HIST_ID: h.ino.toString(), IRX_DIR_VOL: d.dev.toString(), IRX_DIR_ID: d.ino.toString(), IRX_HELPER_SHA: wr.WINDOWS_ROTATION_HELPER_SHA256, IRX_VOL64: vol64},
    armed: {IRX_ARMED: path.toNamespacedPath(armed), IRX_ARMED_VOL: a.dev.toString(), IRX_ARMED_ID: a.ino.toString(), IRX_SEALED_CRE: (a.birthtimeNs / 100n + 116444736000000000n).toString()},
    hist: h, armedStat: a,
  };
}
/** The helper text with its own gate replaced (as in the other direct runs: nothing can write the HKLM approval before the elevated job). */
const ungated = (platform) => {
  const text = platform.WINDOWS_ROTATION_HELPER_TEXT.replace('if($g -eq 0){ Q 28 0 }', 'if($g -eq 0){ $g=1 }');
  if (text === platform.WINDOWS_ROTATION_HELPER_TEXT) throw new Error('the helper text holds no gate to replace');
  return text;
};

/** MR-351 row 25: the real helper's check and publish runs with the history's full 64-bit volume serial (as the real approval read
 * gives it), with its twin that equals it in the low 32 bits only (bit 32 flipped), and with none. */
export async function helperVol64() {
  const platform = await import('../../src/platform.ts');
  const root = tmp('f24v-');
  const hist = path.join(root, 'history.jsonl'), armed = path.join(root, 'history.jsonl.armed-copy');
  fs.writeFileSync(hist, 'original\n'); fs.writeFileSync(armed, 'armed\n');
  const temp = tmp('f24t-');
  const vol64 = await realVol64(platform, hist);
  const twin = (BigInt(vol64) ^ (1n << 32n)).toString();
  const v = directValues(root, hist, armed, vol64), text = ungated(platform);
  const run = (mode, serial) => platform.runWindowsHelper(text, {...v.check, IRX_MODE: mode, IRX_VOL64: serial, ...(mode === 'publish' ? v.armed : {})}, temp).status;
  const state = () => { const h = fs.statSync(hist, {bigint: true}); return {historyOriginal: h.ino === v.hist.ino && fs.readFileSync(hist, 'utf8') === 'original\n', historyIsArmed: h.ino === v.armedStat.ino, armedThere: fs.existsSync(armed)}; };
  const out = {vol64, twin, low32Equal: (BigInt(vol64) & 0xffffffffn) === (BigInt(twin) & 0xffffffffn) && twin !== vol64};
  out.checkTwin = run('check', twin); out.checkEmpty = run('check', ''); out.publishTwin = run('publish', twin); out.afterTwin = state();
  out.checkTrue = run('check', vol64); out.publishTrue = run('publish', vol64); out.afterTrue = state();
  return out;
}

/** MR-351 row 21: the real helper's publish run, once as shipped and once with the armed handle closed right after its successful
 * rename (an instrument), so that the creation-time restore that follows fails natively. Each run in its own folder; the names are
 * read back afterwards. */
export async function helperPublishSetCreFails() {
  const platform = await import('../../src/platform.ts');
  const AFTER_RENAME = " if($e -eq 5){ Q 26 5 }\n Q 24 $e\n}\n";
  const base = ungated(platform);
  if (base.split(AFTER_RENAME).length !== 2) throw new Error('the helper text does not hold exactly one end of the rename block');
  const one = async (text) => {
    const root = tmp('f24c-');
    const hist = path.join(root, 'history.jsonl'), armed = path.join(root, 'history.jsonl.armed-copy');
    fs.writeFileSync(hist, 'original\n'); fs.writeFileSync(armed, 'armed\n');
    const v = directValues(root, hist, armed, await realVol64(platform, hist));
    const r = platform.runWindowsHelper(text, {...v.check, IRX_MODE: 'publish', ...v.armed}, tmp('f24t-'));
    const h = fs.statSync(hist, {bigint: true});
    return {status: r.status, historyIsArmed: h.ino === v.armedStat.ino && fs.readFileSync(hist, 'utf8') === 'armed\n', armedThere: fs.existsSync(armed)};
  };
  const plain = await one(base);
  const failed = await one(base.replace(AFTER_RENAME, () => AFTER_RENAME + '[void]$T::CloseHandle($ha)\n'));
  return {...failed, plain};
}

export const SCENARIOS = {rotate, observe, killed, doctor, approveScenario, helperDirect, approveReal, help, auditLines, helperCheckDenied, helperPublishDenied, helperVol64, helperPublishSetCreFails};
