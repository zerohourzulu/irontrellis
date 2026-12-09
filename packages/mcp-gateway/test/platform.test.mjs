// Windows readiness of the gateway (docs/PLATFORMS.md): upstream commands must be drive-qualified and cannot be .cmd or
// .bat files (Windows runs those only through a shell, which the gateway never uses); private-file mode checks do not
// apply to Windows's synthetic modes; the directory fsync of a durable create is skipped there. The win32 branches run
// with `process.platform` reporting "win32" (the file system stays POSIX).
import { test } from "node:test";
import assert from "node:assert/strict";
import fs, { chmodSync, closeSync, constants as fsConstants, fsyncSync, mkdtempSync, openSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { captureUpstream } from "../dist/upstream.js";
import { durableCreate, isPrivateMode, privateFileCheck, readPrivate, syncDirectory, syncPrivateFileAndDirectory } from "../dist/data.js";
import { snapshotCase } from "../dist/operations.js";
import { setup } from "./fixtures.mjs";
import { tracked } from "./support/tmp.mjs";

async function asPlatform(value, fn) {
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value });
  try { return await fn(); } finally { Object.defineProperty(process, "platform", descriptor); }
}
const workspace = (t) => { const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-gateway-platform-"))); t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 })); return dir; };

test("upstream command on win32: drive-qualified, and never a .cmd/.bat (no shell)", async () => {
  const upstream = (command, cwd) => captureUpstream({ id: "u", command, args: ["server.js"], ...(cwd === undefined ? {} : { cwd }) });
  if (process.platform !== "win32") assert.equal(upstream("/usr/bin/node").command, "/usr/bin/node");
  await asPlatform("win32", () => {
    assert.equal(upstream("C:\\Program Files\\nodejs\\node.exe", "D:\\work").command, "C:\\Program Files\\nodejs\\node.exe");
    for (const command of ["C:\\Users\\me\\AppData\\Roaming\\npm\\npx.cmd", "C:\\tools\\server.BAT"]) {
      assert.throws(() => upstream(command), (e) => e.code === "INVALID_INPUT" && /only through a shell/.test(e.detail), command);
    }
    assert.throws(() => upstream("\\tools\\node.exe"), (e) => e.code === "INVALID_INPUT" && /absolute path/.test(e.detail));
    assert.throws(() => upstream("C:\\tools\\node.exe", "\\work"), (e) => e.code === "INVALID_INPUT" && /"cwd" must be an absolute path/.test(e.detail));
  });
});

test("private files on win32: the synthetic mode is not held against them; a durable create skips the directory fsync", async (t) => {
  if (process.platform !== "win32") assert.equal(isPrivateMode(0o100644), false);
  assert.equal(isPrivateMode(0o100600), true);
  const dir = workspace(t);
  const file = join(dir, "record.json");
  writeFileSync(file, JSON.stringify({ a: 1 }), { mode: 0o644 });
  chmodSync(file, 0o644);
  if (process.platform !== "win32") assert.throws(() => readPrivate(file), (e) => e.code === "STORAGE_UNAVAILABLE" && /owner-only/.test(e.detail));
  await asPlatform("win32", () => {
    assert.equal(isPrivateMode(0o100666), true);
    assert.deepEqual(readPrivate(file), { a: 1 });
    syncDirectory(join(dir, "absent"));
    durableCreate(join(dir, "created.json"), { b: 2 });
  });
  assert.deepEqual(readPrivate(join(dir, "created.json")), { b: 2 });
  if (process.platform !== "win32") assert.throws(() => syncDirectory(join(dir, "absent")), (e) => e.code === "ENOENT");
});

test("a snapshot directory inside the case's storage is refused, whatever the separator (path.relative, not a \"/\" prefix)", async (t) => {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-gateway-platform-"))));
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 10 }));
  const f = await setup(join(root, "case"));
  const location = { historyFile: f.local.historyFile, storage: f.config.storage };
  for (const directory of [f.config.storage, join(f.config.storage, "snapshot"), join(f.config.storage, "..snapshot")]) {
    assert.throws(() => snapshotCase({ ...location, directory }), (e) => e.code === "SNAPSHOT_TARGET_INVALID" || e.code === "STORAGE_UNAVAILABLE", directory);
  }
  assert.throws(() => snapshotCase({ ...location, directory: join(f.config.storage, "..snapshot") }), (e) => e.code === "SNAPSHOT_TARGET_INVALID");
});

// MR-351 row 59 (f21 round 3, data.ts openPrivate): Windows flushes a file only through a handle that may write to it
// (FlushFileBuffers; the fsync of a read-only handle fails EPERM there), so the re-sync of a private file opens it for reading
// AND writing on win32, and only there; nothing is written through it. The opens are observed at node:fs (the product imports
// openSync by name; syncBuiltinESMExports carries the wrapper to it), so the access mode is required on its own, not only
// through a flush that happens to fail. On Windows the native contrast runs as well: a read-only handle's flush is refused there,
// and the product's sync of the same file succeeds.
test("MR-351 row 59: a private file's re-sync opens it read-write on win32 (Windows flushes only a writable handle) and read-only elsewhere; reads stay read-only", async (t) => {
  const dir = workspace(t), file = join(dir, "record.json");
  writeFileSync(file, JSON.stringify({ a: 1 }), { mode: 0o600 });
  chmodSync(file, 0o600);
  const bytes = readFileSync(file);
  const opens = [], original = fs.openSync;
  fs.openSync = function observed(path, flags, ...rest) { if (path === file) opens.push(flags); return original.call(this, path, flags, ...rest); };
  syncBuiltinESMExports();
  t.after(() => { fs.openSync = original; syncBuiltinESMExports(); });
  const mode = (flags) => (typeof flags === "number" ? flags & 3 : flags); // O_ACCMODE: the low two bits on every platform
  const { O_RDONLY, O_RDWR } = fsConstants, writes = (fsConstants.O_CREAT ?? 0) | (fsConstants.O_TRUNC ?? 0) | (fsConstants.O_APPEND ?? 0);
  await asPlatform("win32", () => { syncPrivateFileAndDirectory(file); readPrivate(file); privateFileCheck(file, 1024); });
  assert.equal(opens.length, 3, "the setup observed the product's opens of the file: " + JSON.stringify(opens));
  assert.equal(mode(opens[0]), O_RDWR, "win32: the sync opens the file for reading and writing (Windows flushes only a writable handle)");
  assert.equal(opens[0] & writes, 0, "and never to create, truncate or append");
  assert.deepEqual(opens.slice(1).map(mode), [O_RDONLY, O_RDONLY], "contrast: a read and a check of the same file open it read-only, on win32 too");
  assert.deepEqual(readFileSync(file), bytes, "nothing is written through the read-write handle");
  if (process.platform !== "win32") {
    opens.length = 0;
    syncPrivateFileAndDirectory(file);
    assert.deepEqual(opens.map(mode), [O_RDONLY], "contrast: off Windows the sync opens the file read-only");
  } else {
    // Native: the platform fact the rule answers, then the product's sync of the same file.
    const fd = openSync(file, "r");
    try { assert.throws(() => fsyncSync(fd), (e) => e.code === "EPERM", "Windows refuses the flush of a read-only handle"); } finally { closeSync(fd); }
    opens.length = 0;
    syncPrivateFileAndDirectory(file);
    assert.deepEqual(opens.map(mode), [O_RDWR], "the native sync opened the file read-write and flushed it");
  }
  assert.deepEqual(readFileSync(file), bytes);
});
