// The operator records after a crash (check of the edition, 25 December 2026). STORE-2: a line a killed writer left without its
// newline costs only itself, and a line written only in part is "not recorded". STORE-3: the state file is flushed before it
// takes the old one's place, so a power loss does not leave an empty file, which no later writer may replace (MR-479).
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";

const records = await import("../src/operator-records.ts");
const WIN = process.platform === "win32" && "on Windows these lines go to the computer's record folder, which a full brief makes (L8)";

function home(t) {
  const dir = fs.realpathSync(tracked(fs.mkdtempSync(join(tmpdir(), "irontrellis-oprec-"))));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, "home");
  fs.mkdirSync(path, { mode: 0o700 });
  return path;
}
const append = (at, n) => records.appendOperatorLine("refusal", {}, { n }, { home: at });
const read = (at) => { const r = records.readOperatorStore(at); return { n: r.lines.filter((l) => l.file.startsWith(at)).map((l) => l.line.body.n), malformed: r.malformed }; };

test("STORE-2: a torn last line costs only itself; the next record is read whole", { skip: WIN }, (t) => {
  const at = home(t);
  const first = append(at, 1);
  assert.equal(first.written, true, String(first.cause));
  assert.equal(append(at, 2).written, true);
  fs.truncateSync(first.file, fs.statSync(first.file).size - 40); // the second writer was killed inside its write
  assert.equal(append(at, 3).written, true);
  assert.equal(append(at, 4).written, true);
  assert.deepEqual(read(at), { n: [1, 3, 4], malformed: 1 });
});

test("STORE-2: a record the disk takes only in part is not reported as written, and the next one is read whole", { skip: WIN }, (t) => {
  const at = home(t);
  assert.equal(append(at, 1).written, true);
  const real = fs.writeSync;
  let calls = 0;
  fs.writeSync = function (fd, data, ...rest) {
    calls += 1;
    if (calls === 1) { const b = typeof data === "string" ? Buffer.from(data) : data; return real.call(fs, fd, b, 0, 8); } // the disk takes 8 bytes
    throw Object.assign(new Error("ENOSPC: no space left on device, write"), { code: "ENOSPC" }); // and is full
  };
  syncBuiltinESMExports();
  let short;
  try { short = append(at, 2); } finally { fs.writeSync = real; syncBuiltinESMExports(); }
  assert.deepEqual(short, { written: false, cause: "DISK_FULL" });
  assert.equal(append(at, 3).written, true);
  assert.deepEqual(read(at), { n: [1, 3], malformed: 1 });
});

test("STORE-3: the state file is flushed before it takes the old one's place", (t) => {
  const at = home(t), path = records.cachePath(at), order = [];
  const real = { fsyncSync: fs.fsyncSync, renameSync: fs.renameSync };
  fs.fsyncSync = (fd) => { order.push("flushed, " + fs.fstatSync(fd).ino); return real.fsyncSync(fd); };
  fs.renameSync = (from, to) => { if (to === path) order.push("renamed, " + fs.statSync(from).ino); return real.renameSync(from, to); };
  syncBuiltinESMExports();
  let written;
  try { written = records.writeCache(at, records.emptyCache()); } finally { Object.assign(fs, real); syncBuiltinESMExports(); }
  assert.equal(written, true);
  const ino = fs.statSync(path).ino;
  assert.deepEqual(order, ["flushed, " + ino, "renamed, " + ino]);
});
