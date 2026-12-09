// Test support (--import preload for an irontrellis-mcp-ops child, M3 of FABLE-REVIEW-01): once the host lease file
// gateway-host.lock.json has been removed, the next fsync (recover-dead-host's sync of the record directory) fails EIO, as a
// failing disk would. Nothing else changes. MR-303: with M3_AFTER_UNLINK_TRACE set (Windows, where the folder sync is skipped
// by design), every write-class call after the unlink is written to that file instead, so the test can show none follows.
// MR-308 (audit L4): the trace covers the fs.promises writers too, and is written through the original open/write/close
// (captured before anything is wrapped), so tracing never re-enters a wrapped call.
import fs from "node:fs";
import path from "node:path";
import { syncBuiltinESMExports } from "node:module";
const trace = process.env.M3_AFTER_UNLINK_TRACE;
const real = { unlinkSync: fs.unlinkSync, fsyncSync: fs.fsyncSync, openSync: fs.openSync, writeSync: fs.writeSync, closeSync: fs.closeSync };
let armed = false;
const isLease = (target) => path.basename(String(target)) === "gateway-host.lock.json";
fs.unlinkSync = function (target, ...rest) {
  const r = real.unlinkSync.call(fs, target, ...rest);
  if (isLease(target)) armed = true;
  return r;
};
fs.fsyncSync = function (fd, ...rest) {
  if (armed && trace === undefined) { armed = false; throw Object.assign(new Error("EIO: i/o error, fsync"), { code: "EIO", errno: -5, syscall: "fsync" }); }
  return real.fsyncSync.call(fs, fd, ...rest);
};
if (trace !== undefined) {
  // MR-335: an unlink or remove is traced with its path ("unlinkSync <path>"), so a test can name the one file removed; the other
  // write-class calls are traced by name only.
  const REMOVES = new Set(["unlinkSync", "rmSync", "unlink", "rm", "promises.unlink", "promises.rm"]);
  const note = (name, target) => {
    if (!armed) return;
    const fd = real.openSync.call(fs, trace, "a");
    try { real.writeSync.call(fs, fd, (REMOVES.has(name) && target !== undefined ? name + " " + String(target) : name) + "\n"); } finally { real.closeSync.call(fs, fd); }
  };
  const writes = (flags) => typeof flags === "number" ? (flags & 3) !== 0 || (flags & fs.constants.O_CREAT) !== 0 : /[wa+]/.test(String(flags ?? "r"));
  for (const name of ["fsyncSync", "fdatasyncSync", "writeSync", "writeFileSync", "appendFileSync", "renameSync", "unlinkSync", "rmSync", "rmdirSync", "mkdirSync", "openSync", "truncateSync", "ftruncateSync", "copyFileSync", "symlinkSync", "linkSync", "writevSync"]) {
    const original = fs[name];
    if (typeof original !== "function") continue;
    fs[name] = function (...args) {
      if (name === "openSync" && !writes(args[1])) return original.apply(fs, args);
      // Writes to the standard streams (console output) are not file-system effects.
      if ((name === "writeSync" || name === "writevSync" || name === "fsyncSync") && (args[0] === 1 || args[0] === 2)) return original.apply(fs, args);
      if (!(name === "unlinkSync" && isLease(args[0]))) note(name, args[0]);
      return original.apply(fs, args);
    };
  }
  for (const name of ["fsync", "fdatasync", "write", "writeFile", "appendFile", "rename", "unlink", "rm", "rmdir", "mkdir", "open", "truncate", "ftruncate", "copyFile", "symlink", "link", "writev"]) {
    const original = fs[name];
    if (typeof original !== "function") continue;
    fs[name] = function (...args) { if (!(name === "open" && !writes(typeof args[1] === "function" ? "r" : args[1])) && !((name === "write" || name === "writev") && (args[0] === 1 || args[0] === 2))) note(name, args[0]); return original.apply(fs, args); };
  }
  for (const name of ["writeFile", "appendFile", "rename", "unlink", "rm", "rmdir", "mkdir", "open", "truncate", "copyFile", "symlink", "link"]) {
    const original = fs.promises[name];
    if (typeof original !== "function") continue;
    fs.promises[name] = function (...args) { if (!(name === "open" && !writes(args[1]))) note("promises." + name, args[0]); return original.apply(fs.promises, args); };
  }
}
syncBuiltinESMExports();
