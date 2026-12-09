// Test support (--import preload for an ops CLI child): stops the process with SIGKILL at one point of a snapshot, after
// writing what it saw to KILL_LOG. Replaces node:fs functions for the child only.
//   KILL_AT=syncs       the first KILL_SETTLE record syncs complete; every later one is held; once KILL_PENDING are held
//                       (record syncs in flight), the process is killed (the log names the settled and the held files).
//                       "settled" is in completion order, which the thread pool decides; "submitted" names every
//                       record sync in the order the snapshot asked for it (its plan order). KILL_SETTLE_REVERSE=1
//                       completes the allowed syncs in the reverse of that order (each callback waits 50 ms more than
//                       the next one's), so completion order and plan order differ on every run. The kill comes 300 ms
//                       after both KILL_PENDING syncs are held and the KILL_SETTLE allowed ones have completed.
//   KILL_AT=header      at the first write to snapshot.jsonl, before any byte of the header
//   KILL_AT=midline     at the third write to snapshot.jsonl, after half of its bytes
//   KILL_AT=complete    right after the fsync of the target directory that follows the trailer (KILL_TARGET: its name);
//                       on Windows, which syncs no folder (G19), right after the manifest's fsync that follows the trailer
import fs from 'node:fs';
import path from 'node:path';
import {syncBuiltinESMExports} from 'node:module';
const mode = process.env.KILL_AT, logFile = process.env.KILL_LOG;
const settle = Number(process.env.KILL_SETTLE ?? 0), pendingToKill = Number(process.env.KILL_PENDING ?? 2);
const real = {openSync: fs.openSync, closeSync: fs.closeSync, writeSync: fs.writeSync, fsync: fs.fsync, fsyncSync: fs.fsyncSync};
const names = new Map(), settled = [], held = [], submitted = [];
const reverse = process.env.KILL_SETTLE_REVERSE === '1';
let manifestWrites = 0, trailer = false, allowed = settle, dying = false;
function die(extra) {
  if (dying) return; dying = true;
  const fd = real.openSync.call(fs, logFile, 'w', 0o600);
  real.writeSync.call(fs, fd, JSON.stringify({mode, settled, held, submitted, manifestWrites, trailer, ...extra}) + '\n');
  real.fsyncSync.call(fs, fd); real.closeSync.call(fs, fd);
  process.kill(process.pid, 'SIGKILL');
}
fs.openSync = function (file, ...rest) { const fd = real.openSync.call(fs, file, ...rest); names.set(fd, path.basename(String(file))); return fd; };
fs.closeSync = function (fd) { names.delete(fd); return real.closeSync.call(fs, fd); };
fs.writeSync = function (fd, buffer, offset, length, ...rest) {
  if (names.get(fd) === 'snapshot.jsonl') {
    manifestWrites++;
    if (mode === 'header' && manifestWrites === 1) die({});
    if (mode === 'midline' && manifestWrites === 3) {
      const start = typeof offset === 'number' ? offset : 0, n = typeof length === 'number' ? length : buffer.byteLength - start;
      real.writeSync.call(fs, fd, buffer, start, Math.floor(n / 2));
      die({});
    }
    const view = Buffer.from(buffer.buffer, buffer.byteOffset, buffer.byteLength);
    if (view.toString('utf8', 0, 9) === '{"files":') trailer = true;
  }
  return real.writeSync.call(fs, fd, buffer, offset, length, ...rest);
};
fs.fsyncSync = function (fd) {
  const r = real.fsyncSync.call(fs, fd);
  if (mode === 'complete' && trailer && names.get(fd) === (process.platform === 'win32' ? 'snapshot.jsonl' : process.env.KILL_TARGET)) die({});
  return r;
};
fs.fsync = function (fd, cb) {
  const name = names.get(fd) ?? null;
  if (mode !== 'syncs') return real.fsync.call(fs, fd, cb);
  submitted.push(name);
  if (allowed > 0) {
    allowed--; const wait = reverse ? 50 * allowed : 0;
    return real.fsync.call(fs, fd, (error) => { const done = () => { settled.push(name); cb(error); maybeKill(); }; if (wait > 0) setTimeout(done, wait); else done(); });
  }
  held.push(name);
  maybeKill();
};
let killScheduled = false;
function maybeKill() {
  if (killScheduled || mode !== 'syncs' || held.length < pendingToKill || settled.length < settle) return;
  killScheduled = true; setTimeout(() => die({}), 300);
}
syncBuiltinESMExports();
