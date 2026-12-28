// TEST ONLY: loaded with "node --import" before one operator command. It counts every change the command makes below STOP_ROOTS
// (a JSON list) and writes one line for each to STOP_LOG. With STOP_AT=<n> the process kills itself just before change n; when
// change n is a write to a file, half of the bytes are written first. Without STOP_AT it only counts. No product module is replaced.
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";

const at = Number(process.env.STOP_AT ?? "0"), roots = JSON.parse(process.env.STOP_ROOTS), log = process.env.STOP_LOG;
const real = { ...fs }, files = new Map();
const inside = (p) => typeof p === "string" && roots.some((r) => p === r || p.startsWith(r + "/"));
let n = 0;
function change(what, path, half) {
  n += 1;
  const line = real.openSync(log, "a", 0o600);
  try { real.writeSync(line, n + " " + what + " " + path + "\n"); } finally { real.closeSync(line); }
  if (n !== at) return;
  half?.();
  process.kill(process.pid, "SIGKILL");
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0);
}
const writes = (flags) => typeof flags === "number" ? (flags & (fs.constants.O_WRONLY | fs.constants.O_RDWR | fs.constants.O_CREAT)) !== 0 : typeof flags === "string" && flags !== "r";
fs.openSync = (path, flags, mode) => {
  const changes = inside(path) && writes(flags);
  if (changes) change("open", path);
  const fd = real.openSync(path, flags, mode);
  if (changes) files.set(fd, path); else files.delete(fd);
  return fd;
};
fs.writeSync = (fd, data, ...rest) => {
  if (files.has(fd)) change("write", files.get(fd), () => {
    const bytes = typeof data === "string" ? Buffer.from(data) : Buffer.from(data.buffer, data.byteOffset, data.byteLength).subarray(rest[0] ?? 0);
    real.writeSync(fd, bytes.subarray(0, Math.floor(bytes.length / 2)));
  });
  return real.writeSync(fd, data, ...rest);
};
for (const name of ["mkdirSync", "rmdirSync", "unlinkSync", "rmSync", "chmodSync", "renameSync", "linkSync", "symlinkSync", "truncateSync", "writeFileSync", "appendFileSync", "copyFileSync"]) {
  fs[name] = (first, ...rest) => {
    const path = inside(first) ? first : ["renameSync", "linkSync", "copyFileSync"].includes(name) && inside(rest[0]) ? rest[0] : undefined;
    if (path !== undefined) change(name.slice(0, -4), path);
    return real[name](first, ...rest);
  };
}
syncBuiltinESMExports();
