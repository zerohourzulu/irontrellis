// Witness side-file lock tests (witness-state-lock.test.mjs): an fs gate preload for a child process (node --import).
// It wraps a few node:fs calls and calls syncBuiltinESMExports, so the product's own imports see the wrappers (the technique of
// lock-create-race.test.mjs, here across processes). Configured by the W1_FSGATE environment variable (JSON):
//   { id, observer, lockPath, statePath, clockOriginNs?, rules: [ { on, nth?, action, gate?, marker?, code? } ] }
// It appends to the observer file (O_APPEND, one line per event): "<id> publish" after a rename onto the state file, "<id> leaving"
// just before an unlink of the lock path (Windows: before the close of a descriptor opened on it) and "<id> unlock" after it, or
// "<id> stayed <code>" when that call failed (witness-tenures.mjs reads them), "<id> contended <call> <code>" when an exclusive
// open or link of the lock path fails with EEXIST, EAGAIN or a sharing code.
// Rules (each fires at most once unless `every`):
//   on: "unlink-lock"         just before an unlinkSync of the lock path (nth: the n-th such call, default 1)
//   on: "after-publish-lock"  just before the first lstat/stat/unlink/open/link/close touching the lock path after the publication
//   action: "wait"  write `marker` (when given), then wait until the file `gate` exists
//   on: "before-link-lock" / "after-link-lock"  around a linkSync onto the lock path (POSIX publication of a lock)
//   on: "after-link-claim"   right after a linkSync onto a retirement claim (`<lock>.retire-<generation>`)
//   on: "after-unlink-lock"  right after an unlinkSync of the lock path
//   on: "before-unlock-note"  after the lock was released, before "unlock" is noted (a writer held up there has left)
//   on: "steal-old-lock"  (the test's planted defect; action ignored) a link onto a lock that looks older than 10 s and is taken
//                         removes that lock and links again, whoever holds it: the rule of releases up to 1.0.0-rc.3.1
//   on: "before-write-lock"  before a writeSync to a descriptor opened on the lock path (Windows record)
//   action: "throw" throw an error with `code` (the call is not made); with `every: true` on every matching call
//   action: "kill"  end this process at once (SIGKILL; on Windows a forced termination), as a crash at that point
//   action: "sleep" pause `ms` milliseconds, then go on (a slow step)
//   on: "partial-write-state"  (action ignored) write the first half of a write to the side file's temporary, then end at once
//   on: "open-exlock-temp"  (macOS) before the open of the lock's temporary file with O_EXLOCK (0x20)
// `fakeInexactLockId: true` (Windows): fstat and lstat of the lock report an inode whose top bits mark a file id this host cannot
// prove exact (so windowsInoExact is false for it), consistently for the descriptor and the name.
// `recordCopy: <path>` (Windows): the bytes this process writes to a descriptor opened on the lock path (its lock record) are
// appended to that file too, so a test can learn the record of a lock held with no sharing without reading the lock.
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";

const config = JSON.parse(process.env.W1_FSGATE ?? "{}");
const { id = "?", observer, lockPath, statePath, recordCopy } = config;
const rules = (config.rules ?? []).map((rule) => ({ ...rule, seen: 0, done: false }));
const real = { fstatSync: fs.fstatSync, writeSync: fs.writeSync, renameSync: fs.renameSync, unlinkSync: fs.unlinkSync, openSync: fs.openSync, closeSync: fs.closeSync, linkSync: fs.linkSync, lstatSync: fs.lstatSync, statSync: fs.statSync, appendFileSync: fs.appendFileSync, writeFileSync: fs.writeFileSync, existsSync: fs.existsSync };
// `clockOriginNs` (a process.hrtime value of the test process): each line ends with " t=<ms after that origin>", on the same
// system-wide monotonic clock.
const origin = config.clockOriginNs === undefined ? undefined : BigInt(config.clockOriginNs);
const stamp = () => (origin === undefined ? "" : " t=" + Math.round(Number(process.hrtime.bigint() - origin) / 1000) / 1000);
const note = (line) => { if (observer) real.appendFileSync(observer, id + " " + line + stamp() + "\n"); };
const pause = (ms) => { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); };
const lockFds = new Set();
// Descriptors opened on the side file's temporary (`<state>.tmp-<generation>`), for "partial-write-state".
const stateTempFds = new Set();
let published = false;

function fire(on) {
  for (const rule of rules) {
    if (rule.on !== on || (rule.done && rule.every !== true)) continue;
    rule.seen += 1;
    if (rule.every !== true && rule.seen !== (rule.nth ?? 1)) continue;
    rule.done = true;
    if (rule.action === "sleep") { note("gate-sleep " + on); pause(rule.ms ?? 0); }
    if (rule.action === "kill") { note("gate-kill " + on); process.kill(process.pid, "SIGKILL"); }
    if (rule.action === "throw") { note("gate-throw " + on + " " + rule.code); throw Object.assign(new Error(rule.code + ": gated by the test"), { code: rule.code }); }
    if (rule.action === "wait") {
      if (rule.marker) real.writeFileSync(rule.marker, "");
      note("gate-wait " + on);
      const end = Date.now() + (rule.timeoutMs ?? 30000);
      while (!real.existsSync(rule.gate)) { if (Date.now() > end) { note("gate-timeout " + on); break; } pause(5); }
      note("gate-pass " + on);
    }
  }
}
const isLock = (p) => lockPath !== undefined && String(p) === lockPath;
const afterPublish = (p) => { if (published && isLock(p)) { published = false; fire("after-publish-lock"); } };
const contention = (call, error) => { const code = error?.code; if (code === "EEXIST" || code === "EAGAIN" || code === "EWOULDBLOCK" || code === "EBUSY" || code === "EPERM" || code === "EACCES") note("contended " + call + " " + code); };

fs.renameSync = function (from, to) { const r = real.renameSync.call(this, from, to); if (statePath !== undefined && String(to) === statePath) { note("publish"); published = true; } return r; };
fs.unlinkSync = function (p) {
  afterPublish(p);
  if (!isLock(p)) return real.unlinkSync.call(this, p);
  fire("unlink-lock");
  note("leaving");
  let r;
  try { r = real.unlinkSync.call(this, p); } catch (error) { note("stayed " + (error?.code ?? "UNKNOWN")); throw error; }
  fire("before-unlock-note");
  note("unlock");
  fire("after-unlink-lock");
  return r;
};
const inexact = (s) => (config.fakeInexactLockId === true && s !== undefined && typeof s.ino === "bigint" ? Object.assign(Object.create(Object.getPrototypeOf(s)), s, { ino: s.ino | (8n << 60n) }) : s);
fs.lstatSync = function (p, ...rest) { afterPublish(p); const s = real.lstatSync.call(this, p, ...rest); return isLock(p) ? inexact(s) : s; };
fs.fstatSync = function (fd, ...rest) { const s = real.fstatSync.call(this, fd, ...rest); return lockFds.has(fd) ? inexact(s) : s; };
fs.statSync = function (p, ...rest) { afterPublish(p); return real.statSync.call(this, p, ...rest); };
fs.openSync = function (p, ...rest) { afterPublish(p); if (process.platform === "darwin" && lockPath !== undefined && String(p).startsWith(lockPath + ".new-") && typeof rest[0] === "number" && (rest[0] & 0x20) !== 0) fire("open-exlock-temp"); let fd; try { fd = real.openSync.call(this, p, ...rest); } catch (error) { if (isLock(p)) contention("open", error); throw error; } if (isLock(p)) lockFds.add(fd); if (statePath !== undefined && String(p).startsWith(statePath + ".tmp-")) stateTempFds.add(fd); return fd; };
fs.linkSync = function (from, to) {
  afterPublish(to);
  if (isLock(to)) fire("before-link-lock");
  let r;
  try { r = real.linkSync.call(this, from, to); } catch (error) {
    const steal = isLock(to) && error?.code === "EEXIST" && rules.some((rule) => rule.on === "steal-old-lock") && Date.now() - real.statSync(to).mtimeMs > 10000;
    if (!steal) { if (isLock(to)) contention("link", error); throw error; }
    note("stole");
    real.unlinkSync(to);
    r = real.linkSync.call(this, from, to);
  }
  if (isLock(to)) fire("after-link-lock");
  if (lockPath !== undefined && /\.retire-[0-9a-f]{32}$/.test(String(to)) && String(to).startsWith(lockPath)) fire("after-link-claim");
  return r;
};
fs.writeSync = function (fd, ...rest) {
  if (lockFds.has(fd)) fire("before-write-lock");
  // "partial-write-state": write the first half of this write to the side file's temporary, then end at once (a crash mid-write).
  const partial = stateTempFds.has(fd) ? rules.find((r) => r.on === "partial-write-state" && !r.done) : undefined;
  if (partial !== undefined && Buffer.isBuffer(rest[0]) && rest[0].length > 1) {
    partial.done = true;
    const half = Math.floor(rest[0].length / 2);
    real.writeSync.call(this, fd, rest[0], 0, half, 0);
    note("gate-kill partial-write-state " + half + "/" + rest[0].length);
    process.kill(process.pid, "SIGKILL");
  }
  const written = real.writeSync.call(this, fd, ...rest);
  if (recordCopy !== undefined && lockFds.has(fd) && Buffer.isBuffer(rest[0]) && written > 0) {
    const offset = typeof rest[1] === "number" ? rest[1] : 0;
    real.appendFileSync(recordCopy, rest[0].subarray(offset, offset + written));
  }
  return written;
};
fs.closeSync = function (fd) {
  const releases = lockFds.has(fd) && process.platform === "win32";
  if (releases) note("leaving");
  let r;
  try { r = real.closeSync.call(this, fd); } catch (error) { if (releases) note("stayed " + (error?.code ?? "UNKNOWN")); throw error; }
  lockFds.delete(fd);
  if (releases) { fire("before-unlock-note"); note("unlock"); }
  return r;
};
syncBuiltinESMExports();
