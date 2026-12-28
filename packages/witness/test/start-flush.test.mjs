// What a start reads can come from a process that died between its write and its fsync: whole lines, perhaps not on the disk yet. The
// server confirms them to clients, so it flushes the log, then the checkpoints, then the folder, before the first answer. The calls
// and their order are recorded; no power is cut.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { open } from "node:fs/promises";
import { join } from "node:path";
import { buildHistory, startWitness, tempDir, TestClient } from "./helpers.mjs";

const WINDOWS = process.platform === "win32"; // no folder can be flushed there
const probe = await open(process.execPath), FileHandle = Object.getPrototypeOf(probe);
await probe.close();

/** Records the flushes and handle writes of the data directory's files, by name; the one named `fails` ends in EIO. */
function recorder(dir, fails) {
  const real = { sync: FileHandle.sync, write: FileHandle.write, fsyncSync: fs.fsyncSync }, seen = [];
  const names = () => new Map([[fs.statSync(dir).ino, "folder"], ...fs.readdirSync(dir).map((name) => [fs.statSync(join(dir, name)).ino, name])]);
  const note = (what, stat) => {
    const name = names().get(stat.ino);
    if (name !== "log.jsonl" && name !== "checkpoints.jsonl" && name !== "folder") return;
    seen.push(what + " " + name);
    if (what === "flush" && name === fails) throw Object.assign(new Error("input/output error"), { code: "EIO" });
  };
  FileHandle.sync = async function () { note("flush", await this.stat()); return real.sync.call(this); };
  FileHandle.write = async function (...args) { note("write", await this.stat()); return real.write.apply(this, args); };
  fs.fsyncSync = (fd) => { note("flush", fs.fstatSync(fd)); return real.fsyncSync(fd); };
  syncBuiltinESMExports();
  return { seen, restore: () => { Object.assign(FileHandle, { sync: real.sync, write: real.write }); fs.fsyncSync = real.fsyncSync; syncBuiltinESMExports(); } };
}
/** A data directory with one history and one head, its server stopped. */
async function recorded(work) {
  const { dir, cleanup } = tempDir();
  try {
    const first = await startWitness({ dir }), h = await buildHistory({ name: "flushed" }), client = new TestClient(first.url, first.witness.verifierKey);
    await client.register(h.genesis);
    const again = async (handle) => new TestClient(handle.url, handle.witness.verifierKey).post("/v1/histories/" + h.historyId + "/heads", await h.statement(0, null));
    assert.equal((await again(first)).status, 201);
    await first.close();
    await work(dir, again);
  } finally { cleanup(); }
}
const ORDER = ["flush log.jsonl", "flush checkpoints.jsonl", ...(WINDOWS ? [] : ["flush folder"])];

test("a start flushes the log, the checkpoints and the folder, in this order, before it answers a repeat with a receipt", () => recorded(async (dir, again) => {
  const disk = recorder(dir);
  let handle;
  try { handle = await startWitness({ dir, init: false }); } finally { disk.restore(); }
  try {
    assert.deepEqual(disk.seen, ORDER);
    const repeat = await again(handle);
    assert.deepEqual([repeat.status, repeat.json.status], [200, "ALREADY_WITNESSED"]);
  } finally { await handle.close(); }
}));

test("a log line without a checkpoint: it is flushed before a checkpoint over it is signed", () => recorded(async (dir, again) => {
  const file = join(dir, "checkpoints.jsonl"), lines = fs.readFileSync(file, "utf8").split("\n");
  fs.writeFileSync(file, lines.slice(0, -2).join("\n") + "\n");
  const disk = recorder(dir);
  let handle;
  try { handle = await startWitness({ dir, init: false }); } finally { disk.restore(); }
  try {
    assert.deepEqual(disk.seen, [...ORDER, "write checkpoints.jsonl", "flush checkpoints.jsonl"]);
    assert.equal((await again(handle)).json.status, "ALREADY_WITNESSED");
  } finally { await handle.close(); }
}));

for (const name of ["log.jsonl", "checkpoints.jsonl", ...(WINDOWS ? [] : ["folder"])]) test("the flush of " + name + " fails: the server doesn't start, and its lock is gone", () => recorded(async (dir, again) => {
  const disk = recorder(dir, name);
  try { await assert.rejects(startWitness({ dir, init: false }).then((started) => started.close()), { code: "EIO" }); } finally { disk.restore(); }
  assert.equal(fs.existsSync(join(dir, "server.lock")), false);
  const handle = await startWitness({ dir, init: false });
  try { assert.equal((await again(handle)).json.status, "ALREADY_WITNESSED"); } finally { await handle.close(); }
}));
