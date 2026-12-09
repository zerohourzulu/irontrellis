// Test support for the windowed record copy (snapshot2 copyRecords with a window): small cases with an odd number of record
// files (packed and unpacked), a unit-level copy over a real plan, the generator driver, and a node:fs stand-in that holds,
// orders or fails record syncs and logs every descriptor's open, sync and close. It replaces node:fs functions for its own
// process only (node --test runs each file in its own process); every replacement is undone by restore().
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {syncBuiltinESMExports} from 'node:module';
import {openHistoryStore} from '@ramex-labs/irontrellis';
import {createDemoCase} from '../../dist/demo.js';
import {createGateway} from '../../dist/gateway.js';
import {acquireHostLease, packCase} from '../../dist/operations.js';
import {copyRecords, openManifest, planSnapshot, releasePlan, slotFromConfigBytes, boundSlot} from '../../dist/snapshot2.js';
import {closeHeld, createChildDirectory, holdAncestry, syncHeld} from '../../dist/anchored-walk.js';

export const sha = b => createHash('sha256').update(b).digest('hex');
/** A packed format-2 case (one gateway call, one pack batch) plus `orphans` loose files at the record directory's root. */
export async function packedCase(dir, orphans) {
  const f = await createDemoCase(dir);
  const g = await createGateway({...f.config, local: f.local});
  const r = await g.run('create_incident_ticket', {title: 'Window case'});
  if (r.status !== 'RESPONSE_RETAINED') throw new Error('demo call: ' + r.status);
  await g.close();
  await packCase(f.configFile);
  try { f.owner.close(); } catch {}
  for (let i = 0; i < orphans; i++) fs.writeFileSync(path.join(dir, 'records', 'Notes-' + i + '.txt'), 'note ' + i + '\n'.repeat(i % 7), {mode: 0o600});
  return {historyFile: f.config.local?.historyFile ?? f.local.historyFile, storage: path.join(dir, 'records'), configFile: f.configFile};
}
/** An unpacked case: per-call calls, each stem's barriers folder with `records` files, so the copy walks nested folders. */
export async function unpackedCase(dir, calls, records) {
  const f = await createDemoCase(dir, {mode: 'per-call', recordCalls: true});
  const core = await import('@ramex-labs/irontrellis');
  const local = {...f.local, signer: core.loadOwnerKeyFile(core.ownerKeyPathFor(f.local.historyFile))};
  const g = await createGateway({...f.config, local});
  for (let i = 0; i < calls; i++) { const r = await g.run('create_incident_ticket', {title: 'Window ' + i}); if (r.status !== 'FORWARDED') throw new Error('demo call: ' + r.status); }
  await g.close();
  try { f.owner.close(); } catch {}
  const rec = path.join(dir, 'records'), stems = [...new Set(fs.readdirSync(rec).filter(n => /^[0-9a-f]{64}\./.test(n)).map(n => n.slice(0, 64)))];
  fs.mkdirSync(path.join(rec, 'barriers'), {mode: 0o700});
  for (const s of stems) { const d = path.join(rec, 'barriers', s); fs.mkdirSync(d, {mode: 0o700}); for (let i = 0; i < records; i++) fs.writeFileSync(path.join(d, 'barrier-' + s.slice(0, 8) + '-' + i + '.json'), JSON.stringify({barrier: i}) + '\n', {mode: 0o600}); }
  return {historyFile: f.local.historyFile, storage: rec};
}
/** A private copy of a case folder (modes kept). */
export function copyCase(from, to) { fs.cpSync(from, to, {recursive: true, preserveTimestamps: true}); }
/** Drive a windowed copy: wait for each promise it yields, then resume it. */
export async function drive(steps) { for (let s = steps.next(); s.done !== true; s = steps.next()) await s.value; }
/** The record copy alone, over a real plan and the real host lease: target/records, target/snapshot.jsonl (header, one line
 * per records entry, trailer). window undefined: the serial copy. Returns the manifest bytes; throws what the copy threw. */
export async function copyOnly(c, target, window, {beforeCopy} = {}) {
  const store = openHistoryStore(c.historyFile);
  let state;
  try { state = store.state(); } finally { store.close?.(); }
  const slot = c.configFile === undefined ? boundSlot(undefined, state) : slotFromConfigBytes(fs.readFileSync(c.configFile), state, () => new Error('config'));
  const lease = acquireHostLease(c.storage);
  const chain = holdAncestry(target);
  let plan, targetHeld, recordsHeld, manifest, finished = false;
  try {
    plan = planSnapshot(c.storage, state, slot, 1);
    targetHeld = createChildDirectory(chain.at(-1), path.basename(target));
    recordsHeld = createChildDirectory(targetHeld, 'records');
    manifest = openManifest(targetHeld, {head: state.head, admissions: plan.admissions, allowance: plan.allowance, bound: plan.bound, slot: plan.slot});
    beforeCopy?.(plan, lease);
    if (window === undefined) copyRecords(plan, recordsHeld, manifest, () => lease.assertOwned());
    else await drive(copyRecords(plan, recordsHeld, manifest, () => lease.assertOwned(), window));
    manifest.finish(); finished = true;
    syncHeld(recordsHeld); syncHeld(targetHeld);
    return {manifest: fs.readFileSync(path.join(target, 'snapshot.jsonl')), files: plan.lists.files.length, packed: plan.packed.length};
  } finally {
    if (!finished) manifest?.closeIncomplete();
    // The target's chain is the held ancestry: closing the target closes it too.
    if (recordsHeld !== undefined) closeHeld(recordsHeld);
    if (targetHeld !== undefined) closeHeld(targetHeld); else for (const d of chain) fs.closeSync(d.fd);
    if (plan !== undefined) releasePlan(plan);
    try { lease.release(); } catch {}
  }
}
/** Every entry of a folder, sorted: path, kind, mode and, for a file, its size and SHA-256. */
export function tree(dir) {
  const out = [];
  const walk = rel => { for (const n of fs.readdirSync(path.join(dir, rel)).sort()) { const r = rel ? rel + '/' + n : n, p = path.join(dir, r), s = fs.lstatSync(p), mode = (s.mode & 0o777).toString(8);
    if (s.isDirectory()) { out.push(r + ' dir ' + mode); walk(r); } else out.push(r + ' file ' + mode + ' ' + s.size + ' ' + sha(fs.readFileSync(p))); } };
  walk(''); return out;
}
/** Seeded generator (mulberry32) for completion orders; the seed is printed by the test that uses it. */
export function rng(seed) { let a = seed >>> 0; return () => { a = (a + 0x6D2B79F5) >>> 0; let t = a; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }; }
const errno = (code, what) => Object.assign(new Error(code + ': injected ' + what), {code});
/**
 * Replace node:fs open, write, fsync and close for this process. Each open descriptor gets a generation (a reused number is a
 * new generation). fsync(fd, cb) is held: completions run later, one per turn, in submission order or in an order drawn
 * from `random`; each does the real fsyncSync first. Options: throwAt (the nth fsync submission throws EIO), failSync(name)
 * (the sync of that target completes with EIO), failWrite(name, nth) (the nth write to that file throws the code returned), onSubmit(name, n),
 * failSyncSync(name) (a synchronous fsync of that file throws EIO), hold (completions wait until release() is called), holdOnly(name) (only those syncs wait until release()). The log records every event in order.
 */
export function standIn({random, throwAt, failSync, failWrite, failSyncSync, onSubmit, hold = false, holdOnly} = {}) {
  const real = {openSync: fs.openSync, closeSync: fs.closeSync, writeSync: fs.writeSync, fsync: fs.fsync, fsyncSync: fs.fsyncSync};
  const log = [], open = new Map(), pending = [], writes = new Map();
  let generation = 0, submitted = 0, held = hold, scheduled = false, restored = false, maxPending = 0, holdingSome = holdOnly !== undefined;
  const nameOf = fd => open.get(fd)?.name;
  const schedule = () => {
    const ready = () => pending.filter(p => !(holdingSome && holdOnly(p.name)));
    if (scheduled || held || ready().length === 0) return;
    scheduled = true;
    setImmediate(() => {
      scheduled = false;
      const can = ready();
      if (held || can.length === 0) return;
      const pick = can[random === undefined ? 0 : Math.floor(random() * can.length)], p = pending.splice(pending.indexOf(pick), 1)[0];
      let error = null;
      if (failSync?.(p.name) === true) error = errno('EIO', 'sync of ' + p.name);
      else { try { real.fsyncSync.call(fs, p.fd); } catch (e) { error = e; } }
      log.push({op: 'settle', fd: p.fd, generation: p.generation, name: p.name, n: p.n, error: error?.code ?? null});
      p.cb(error);
      schedule();
    });
  };
  fs.openSync = function (file, ...rest) { const fd = real.openSync.call(fs, file, ...rest); const g = ++generation; open.set(fd, {generation: g, name: path.basename(String(file))}); log.push({op: 'open', fd, generation: g, name: path.basename(String(file))}); return fd; };
  fs.closeSync = function (fd) { const o = open.get(fd); log.push({op: 'close', fd, generation: o?.generation ?? null, name: o?.name ?? null}); open.delete(fd); return real.closeSync.call(fs, fd); };
  fs.writeSync = function (fd, buffer, ...rest) {
    const name = nameOf(fd), nth = (writes.get(name) ?? 0) + 1; if (name !== undefined) writes.set(name, nth);
    const code = name === undefined ? undefined : failWrite?.(name, nth);
    if (code) { log.push({op: 'write-fail', fd, name, code, nth}); throw errno(code, 'write to ' + name); }
    const n = real.writeSync.call(fs, fd, buffer, ...rest);
    if (name === 'snapshot.jsonl') log.push({op: 'manifest-write', fd, generation: open.get(fd)?.generation ?? null, text: Buffer.from(buffer.buffer, buffer.byteOffset, buffer.byteLength).toString('utf8')});
    return n;
  };
  fs.fsyncSync = function (fd) {
    const o = open.get(fd);
    if (o !== undefined && failSyncSync?.(o.name) === true) { log.push({op: 'fsyncSync-fail', fd, generation: o.generation, name: o.name}); throw errno('EIO', 'fsyncSync of ' + o.name); }
    log.push({op: 'fsyncSync', fd, generation: o?.generation ?? null, name: o?.name ?? null}); return real.fsyncSync.call(fs, fd);
  };
  fs.fsync = function (fd, cb) {
    const o = open.get(fd), n = ++submitted;
    if (throwAt === n) { log.push({op: 'submit-throw', fd, generation: o?.generation ?? null, name: o?.name ?? null, n}); throw errno('EIO', 'submission ' + n); }
    log.push({op: 'submit', fd, generation: o?.generation ?? null, name: o?.name ?? null, n});
    pending.push({fd, generation: o?.generation ?? null, name: o?.name ?? null, n, cb}); maxPending = Math.max(maxPending, pending.length);
    onSubmit?.(o?.name ?? null, n);
    schedule();
  };
  syncBuiltinESMExports();
  return {
    log, pending: () => pending.length, maxPending: () => maxPending,
    release() { held = false; holdingSome = false; schedule(); },
    restore() { if (restored) return; restored = true; Object.assign(fs, real); syncBuiltinESMExports(); },
  };
}
/** Descriptor custody from a stand-in log: every synced target closed exactly once, after its sync settled; no record
 * file's descriptor closed twice (a close of a number whose last event was a record file's close); returns the number of
 * syncs submitted. (The snapshot command closes its held ancestor directories more than once, through closeHeld's chain
 * walk, within one synchronous step; that is not a record descriptor.) */
export function assertCustody(assert, log, what) {
  const closes = new Map(), records = new Set(log.filter(e => e.op === 'submit' || e.op === 'submit-throw').map(e => e.name)), last = new Map();
  for (const [i, e] of log.entries()) {
    if (e.op === 'open') last.set(e.fd, e);
    if (e.op !== 'close') continue;
    if (e.generation === null) { const before = last.get(e.fd); assert.ok(!(before?.op === 'close' && records.has(before.name)), what + ': ' + before?.name + ' closed twice (fd ' + e.fd + ')'); }
    else { const k = e.fd + '/' + e.generation; assert.equal(closes.has(k), false, what + ': ' + e.name + ' closed twice'); closes.set(k, i); }
    last.set(e.fd, e);
  }
  let submitted = 0;
  for (const [i, e] of log.entries()) {
    if (e.op !== 'submit') continue;
    submitted++;
    const k = e.fd + '/' + e.generation, settled = log.findIndex(x => x.op === 'settle' && x.fd === e.fd && x.generation === e.generation);
    assert.ok(settled > i, what + ': the sync of ' + e.name + ' settled');
    assert.ok(closes.has(k), what + ': ' + e.name + ' was closed');
    assert.ok(closes.get(k) > settled, what + ': ' + e.name + ' was closed only after its sync settled');
  }
  return submitted;
}
