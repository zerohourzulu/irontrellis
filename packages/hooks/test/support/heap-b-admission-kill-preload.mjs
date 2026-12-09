// Test support (--import preload for a hook child, SPEC-HEAP-SELF-RAISE-05 T29): the process kills itself with SIGKILL at one
// boundary of a session admission, writing what it saw to HEAPB_KILL_LOG first. HEAPB_KILL_AT:
//   key-written           right after the session key file is renamed into place (before the admission is appended)
//   epoch-appended        right after the history line of CONTROL_EPOCH_ADVANCED is written (the fence), before the admission
//   admission-complete    right after the history line of RUNTIME_SESSION_ADMITTED is written in full (no answer given)
//   admission-incomplete  after half of the bytes of that line are written
import fs from "node:fs";
import path from "node:path";
import { syncBuiltinESMExports } from "node:module";
const mode = process.env.HEAPB_KILL_AT, log = process.env.HEAPB_KILL_LOG;
const real = { renameSync: fs.renameSync, writeSync: fs.writeSync, openSync: fs.openSync, writeFileSync: fs.writeFileSync };
const die = (what) => { real.writeFileSync.call(fs, log, mode + " " + what + "\n"); process.kill(process.pid, "SIGKILL"); };
fs.renameSync = function (from, to, ...rest) {
  const r = real.renameSync.call(fs, from, to, ...rest);
  if (mode === "key-written" && /\.tmp$/.test(String(from)) && path.basename(path.dirname(String(to))).endsWith(".sessions") && String(to).endsWith(".json")) die(String(to));
  return r;
};
fs.writeSync = function (fd, data, ...rest) {
  const text = typeof data === "string" ? data : Buffer.from(data.buffer, data.byteOffset, data.byteLength).toString("utf8");
  if (mode === "epoch-appended" && text.includes('"type":"CONTROL_EPOCH_ADVANCED"')) { const r = real.writeSync.call(fs, fd, data, ...rest); die("epoch line"); return r; }
  if (mode === "admission-complete" && text.includes('"type":"RUNTIME_SESSION_ADMITTED"')) { const r = real.writeSync.call(fs, fd, data, ...rest); die("admission line"); return r; }
  if (mode === "admission-incomplete" && text.includes('"type":"RUNTIME_SESSION_ADMITTED"')) {
    const bytes = Buffer.from(text, "utf8");
    real.writeSync.call(fs, fd, bytes, 0, Math.floor(bytes.length / 2));
    die("half of the admission line");
  }
  return real.writeSync.call(fs, fd, data, ...rest);
};
syncBuiltinESMExports();
