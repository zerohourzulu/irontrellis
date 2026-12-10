// Worker for the store test "locking: a reclaim whose rename another reclaimer overtook" (f21 round 4, U1).
// argv: <history> <mode free|held> <dead pid> <live pid>.
// Forces, in one process, the interleaving the Windows race produced: the reclaimer's rename of the stale lock succeeds, then
// the competing reclaimer's rename (by the handle it opened before) moves the file on, so nothing is left at this aside; the
// competitor then deletes the stale lock and, in "held", takes the lock itself (a live lock of <live pid>). Prints what the
// store's withExclusiveWriter did and what the lock path holds afterwards.
import fs, { closeSync, futimesSync, openSync, readFileSync, writeSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { hostname } from "node:os";

const [path, mode, deadPidText, livePidText] = process.argv.slice(2);
const lock = `${fs.realpathSync(path)}.writer-lock`, deadPid = Number(deadPidText), livePid = Number(livePidText);
const holderPid = (file) => { try { return JSON.parse(readFileSync(file, "utf8")).pid; } catch { return undefined; } };
const realRename = fs.renameSync, realUnlink = fs.unlinkSync;
let overtaken = 0;
fs.renameSync = (from, to) => {
  realRename(from, to);
  if (String(from) === lock && String(to).includes(".stale-") && overtaken === 0) {
    overtaken += 1;
    realRename(to, `${to}.moved-on`);            // the competitor's rename, by its earlier handle, moves the file on
    realUnlink(`${to}.moved-on`);                // the competitor judged it stale and deletes it
    if (mode === "held") {                         // ... and takes the lock: a live writer now holds it
      const fd = openSync(lock, "wx", 0o600);
      writeSync(fd, JSON.stringify({ pid: livePid, hostname: hostname(), createdAt: Date.now(), pidNamespace: LOCK_PID_NAMESPACE }));
      closeSync(fd);
    }
  }
};
syncBuiltinESMExports();
const { openHistoryStore, LOCK_PID_NAMESPACE } = await import("../src/store.ts");
const fd = openSync(lock, "wx", 0o600);
const old = Date.now() - 120_000;
writeSync(fd, JSON.stringify({ pid: deadPid, hostname: hostname(), createdAt: old, pidNamespace: LOCK_PID_NAMESPACE }));
futimesSync(fd, old / 1000, old / 1000);
closeSync(fd);
const store = openHistoryStore(path);
let result;
try { store.withExclusiveWriter(() => { result = { entered: true, lockHolder: holderPid(lock) }; }); }
catch (error) { result = { entered: false, code: error.code, stale: error.detail?.stale, holder: error.detail?.holder?.pid }; }
process.stdout.write(JSON.stringify({ ...result, overtaken, lockAfter: holderPid(lock) ?? null }));
