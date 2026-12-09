// TEST ONLY (write-bound.test.mjs): preloaded with --import into a hook process. Every file-system call on a path that
// starts with IRONTRELLIS_TEST_FS_PREFIX is noted as one JSON line {pid, op, path (the rest after the prefix), to, flags} in
// IRONTRELLIS_TEST_FS_LOG, and so is every write, truncation or fsync through a descriptor openSync returned for such a
// path, so a test can count what one hook process wrote beside the history. Nothing else changes: each call goes on to
// the real function. Batch 14b (r19): every line carries `uid`, a random id of the process (Windows reuses process ids), a
// rename is noted AFTER the real call with its outcome (`ok`, and `code` when it threw: a failed replace is not a rewrite),
// and a write through a descriptor of the refusal bucket's temporary file carries the bytes written (`data`). Batch 14c: an unlink
// is also noted after the call with its outcome, and a write to the pending-count file carries its bytes (the batch it appends). syncBuiltinESMExports makes the named imports (import { openSync } from "node:fs")
// see the wrappers, as this runs before the hook's own modules load.
import fs from "node:fs";
import fsp from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";

const prefix = process.env.IRONTRELLIS_TEST_FS_PREFIX, log = process.env.IRONTRELLIS_TEST_FS_LOG;
const uid = `${process.pid}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
if (prefix && log) {
  const appendLine = fs.appendFileSync.bind(fs);
  const rest = (path) => (typeof path === "string" && path.startsWith(prefix) ? path.slice(prefix.length) : undefined);
  const note = (op, path, extra = {}) => {
    const p = rest(path), to = rest(extra.to);
    if (p === undefined && to === undefined) return;
    appendLine(log, `${JSON.stringify({ pid: process.pid, uid, op, path: p ?? null, to: to ?? null, flags: extra.flags ?? null, ...(extra.ok === undefined ? {} : { ok: extra.ok }), ...(extra.code === undefined ? {} : { code: extra.code }), ...(extra.data === undefined ? {} : { data: extra.data }) })}\n`);
  };
  const flagsOf = (flags) => (typeof flags === "number" || typeof flags === "string" ? flags : null);
  const opened = new Map(); // descriptor -> path, for the paths noted
  for (const name of ["openSync", "renameSync", "unlinkSync", "writeFileSync", "appendFileSync", "linkSync", "rmSync"]) {
    const real = fs[name];
    fs[name] = function (path, ...args) {
      if (name === "renameSync" || name === "unlinkSync") {
        let result;
        const to = name === "renameSync" ? { to: args[0] } : {};
        try { result = real.call(this, path, ...args); } catch (error) { note(name, path, { ...to, ok: false, code: error?.code ?? "unknown" }); throw error; }
        note(name, path, { ...to, ok: true });
        return result;
      }
      note(name, path, name === "openSync" ? { flags: flagsOf(args[0] ?? "r") } : name === "linkSync" ? { to: args[0] } : {});
      const result = real.call(this, path, ...args);
      if (name === "openSync" && rest(path) !== undefined) opened.set(result, path);
      return result;
    };
  }
  for (const name of ["writeSync", "ftruncateSync", "fsyncSync", "closeSync"]) {
    const real = fs[name];
    fs[name] = function (fd, ...args) {
      const path = opened.get(fd);
      if (path !== undefined && name !== "closeSync") {
        const bucketTemporary = name === "writeSync" && ((rest(path) ?? "").startsWith(".refusals.bucket.") || rest(path) === ".refusals.ratelimited");
        note(name, path, bucketTemporary ? { data: (typeof args[0] === "string" ? args[0] : Buffer.isBuffer(args[0]) ? args[0].toString("utf8") : Buffer.from(args[0]).toString("utf8")).slice(0, 4096) } : {});
      }
      if (name === "closeSync") opened.delete(fd);
      return real.call(this, fd, ...args);
    };
  }
  for (const name of ["open", "rename", "unlink", "writeFile", "appendFile"]) {
    const real = fsp[name];
    fsp[name] = function (path, ...args) {
      note(`promises.${name}`, path, name === "open" ? { flags: flagsOf(args[0] ?? "r") } : name === "rename" ? { to: args[0] } : {});
      return real.call(this, path, ...args);
    };
  }
  syncBuiltinESMExports();
}
