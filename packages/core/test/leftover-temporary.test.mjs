// STORE-1 (check of the edition, 25 December 2026): a side file is written to a temporary name and renamed. A process that is
// killed between the two leaves its temporary file. The name was <file>.tmp-<pid>-1 for the first write of every process, so a
// later process with the same pid (in a container: always 1) could not make its own temporary file (EEXIST): its event was
// recorded, the command failed, and the pinned head stayed behind, in every later run.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
const { addReaderPin, readReaderPins, readerPinsPathFor } = await import("../src/reader-pins.ts");
const { pendingRotationPathFor, writePendingRotation } = await import("../src/rotation-pending.ts");
const CRASH = fileURLToPath(new URL("./crash-worker.mjs", import.meta.url));
const SAME_PID = new URL("./support/same-pid-leftover.mjs", import.meta.url).href; // --import takes a URL: a bare path fails on Windows

async function history(t) {
  const dir = tracked(fs.mkdtempSync(join(tmpdir(), "irontrellis-leftover-")));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const historyFile = join(dir, "history.jsonl"), domain = core.createLocalDomain();
  const owner = await core.createLocalOwner({ historyFile, domain, owner: "operations", controller: "operator", now: () => 1_000, witness: false });
  return { dir, historyFile, domain, owner };
}
const temporaries = (path) => fs.readdirSync(dirname(path)).filter((n) => n.startsWith(basename(path) + ".tmp-"));
const run = (h, cut, id, node = []) => spawnSync(process.execPath, ["--experimental-strip-types", ...node, CRASH, h.historyFile, cut, id, JSON.stringify(h.domain)], { encoding: "utf8" });
const pinned = (h) => JSON.parse(fs.readFileSync(h.historyFile + ".head", "utf8")).position;

test("STORE-1: a pin's temporary file left by a killed process does not stop a later process with the same pid", async (t) => {
  const h = await history(t), pin = h.historyFile + ".head", before = pinned(h);
  const killed = run(h, "before-pin-replace", "first");
  assert.match(killed.stdout, /CUT before-pin-replace/, killed.stdout + killed.stderr);
  const left = temporaries(pin);
  assert.equal(left.length, 1, "the killed process left its temporary file: " + left);
  // The next process gets the pid of the killed one: its own pid is put into the name of the file that was left.
  const later = run(h, "none", "second", ["--import", SAME_PID]);
  assert.match(later.stderr, /LEFTOVER RENAMED 1/, later.stderr);
  assert.equal(JSON.parse(later.stdout).ok, true, "the write is reported as done: " + later.stdout);
  assert.equal(pinned(h), before + 2, "the pinned head names the new event");
  assert.equal(core.verifyHistory(h.historyFile).ok, true);
});

test("STORE-1: a pin write that fails on a full disk leaves no temporary file", async (t) => {
  const h = await history(t), pin = h.historyFile + ".head", before = pinned(h);
  const real = fs.fsyncSync;
  let hit = 0;
  fs.fsyncSync = (fd) => {
    if (temporaries(pin).length > 0) { hit += 1; throw Object.assign(new Error("ENOSPC: no space left on device, fsync"), { code: "ENOSPC" }); }
    return real(fd);
  };
  syncBuiltinESMExports();
  let error;
  try { await h.owner.createAgent({ id: "bea" }); } catch (e) { error = e; } finally { fs.fsyncSync = real; syncBuiltinESMExports(); }
  assert.equal(hit, 1, "the pin's flush was reached");
  assert.equal(error?.code, "WRITE_UNCONFIRMED", "reported as before: " + String(error?.message));
  assert.equal(pinned(h), before, "the old pin is untouched");
  assert.deepEqual(temporaries(pin), [], "nothing is left beside it");
});

test("STORE-1: the reader-pin cache is written although a dead process with this pid left its temporary files", (t) => {
  const dir = tracked(fs.mkdtempSync(join(tmpdir(), "irontrellis-leftover-")));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const path = readerPinsPathFor(join(dir, "history.jsonl")), H = (c) => "0x" + c.repeat(64);
  for (let n = 1; n <= 50; n += 1) fs.writeFileSync(path + ".tmp-" + process.pid + "-" + n, "half");
  addReaderPin(path, H("a"), { version: "irontrellis-head-attestation/2", domain: { deployment: "d", owner: "o" }, head: { hash: H("d"), position: 3, canonicalTime: 1003 }, stateRoot: H("c"), projectionHead: null, keyId: "k1", scheme: "ed25519", signature: "0x" + "ab".repeat(64) });
  assert.equal(readReaderPins(path, H("a")).entries.length, 1);
  assert.equal(temporaries(path).length, 50, "files of other writers are left alone");
});

test("STORE-1: an owner key rotation is not stopped by temporary files a dead process with this pid left", async (t) => {
  const h = await history(t);
  const retired = h.historyFile + ".owner-key.owner_1.retired.json";
  for (let n = 1; n <= 50; n += 1) fs.writeFileSync(retired + ".tmp-" + process.pid + "-" + n, "half");
  const result = await h.owner.rotateOwnerKey();
  assert.equal(result.retiredKeyFile, retired, "the retired key was archived");
});

test("STORE-1: a prepared rotation is written although a dead process with this pid left its temporary files", (t) => {
  const dir = tracked(fs.mkdtempSync(join(tmpdir(), "irontrellis-leftover-")));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const path = pendingRotationPathFor(join(dir, "history.jsonl"));
  for (let n = 1; n <= 50; n += 1) fs.writeFileSync(path + ".tmp-" + process.pid + "-" + n, "half");
  writePendingRotation(path, { stand: "in" });
  assert.equal(fs.readFileSync(path, "utf8"), '{"stand":"in"}\n');
});
