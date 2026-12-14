// Platform cases of the witness side file's lock (WITNESS-STATE-FIX-DESIGN-02 section 13; Astra 20261213T001608Z: native results
// through the actual helpers, with explicit per-platform applicability). D1 runs on macOS, L1-L4 on Linux, W1-W2 on Windows;
// each is skipped elsewhere with its platform named (a skip is not a pass).
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { closeSync, constants, existsSync, lstatSync, openSync, readFileSync, readSync, writeFileSync } from "node:fs";
import { hostname } from "node:os";
import { join } from "node:path";
import { setup, start, until, show, ORIGIN } from "./support/witness-writers.mjs";
const platform = await import("../src/platform.ts");
const { hostPlace, processIdentity, bootId } = await import("../src/process-place.ts");
const { readWitnessState } = await import("../src/witness-state.ts");
const LINUX = process.platform === "linux", DARWIN = process.platform === "darwin", WIN = process.platform === "win32";

test("D1 (macOS) the lock's temporary file through the actual helper: write-only O_EXLOCK holds the flock; O_RDWR with the helper is EINVAL; wx+ holds none", { skip: DARWIN ? false : "macOS only" }, () => {
  const ws = setup();
  const NB = constants.O_NONBLOCK, X = platform.DARWIN_O_EXLOCK;
  const held = join(ws.dir, "held");
  const fd = platform.openNewFileAtName(held, 0o600, X | NB);
  try {
    assert.throws(() => openSync(held, constants.O_RDONLY | X | NB), (e) => e.code === "EAGAIN" || e.code === "EWOULDBLOCK", "a second exclusive opener is refused");
    assert.equal(readFileSync(held, "utf8"), "", "an ordinary reader still opens it");
    assert.throws(() => readSync(fd, Buffer.alloc(1), 0, 1, 0), (e) => e.code === "EBADF", "the holder's descriptor is write-only");
  } finally { closeSync(fd); }
  closeSync(openSync(held, constants.O_RDONLY | X | NB)); // released with the descriptor
  assert.throws(() => platform.openNewFileAtName(join(ws.dir, "rw"), 0o600, constants.O_RDWR | X | NB), (e) => e.code === "EINVAL", "no access mode may be passed");
  const plain = join(ws.dir, "plain");
  const fd2 = platform.openNewFileAtName(plain, 0o600, "wx+");
  try { closeSync(openSync(plain, constants.O_RDONLY | X | NB)); } finally { closeSync(fd2); } // wx+ holds no flock
});

/** A version-2 lock record as this release writes it, with the fields a test chooses. */
function record(fields) {
  return JSON.stringify({ version: "irontrellis-witness-lock/2", generation: randomBytes(16).toString("hex"), proof: "procfs", host: hostname(), place: hostPlace(), pid: 1, createdAt: Date.now(), ...fields });
}
function deadPid() {
  return new Promise((resolve) => { const cp = spawn(process.execPath, ["-e", "0"], { stdio: "ignore" }); cp.on("exit", () => resolve(cp.pid)); });
}
async function writerOutcome(ws) {
  const b = start(ws, "b" + randomBytes(2).toString("hex"), { edit: { kind: "policy", origin: ORIGIN } });
  const end = await b.ended;
  return { result: b.result(), ms: end.ms };
}

test("L1 (Linux) a lock whose pid now names another process (a different start time) is ENDED and retired", { skip: LINUX ? false : "Linux only" }, async (t) => {
  const ws = setup();
  const live = spawn(process.execPath, ["-e", "setTimeout(() => {}, 30000)"], { stdio: "ignore" });
  t.after(() => live.kill("SIGKILL"));
  await until(() => processIdentity(live.pid) !== undefined, "the live process's identity");
  writeFileSync(ws.lockPath, record({ pid: live.pid, identity: `linux:${bootId()}:1` }));
  const { result } = await writerOutcome(ws);
  assert.equal(result.ok, true, show(result));
});

test("L2 (Linux) a lock whose pid belongs to another account (EPERM) stays held, even if its start time differs", { skip: !LINUX ? "Linux only" : process.getuid?.() === 0 ? "needs a non-root account (root may signal pid 1)" : false }, async () => {
  const ws = setup();
  writeFileSync(ws.lockPath, record({ pid: 1, identity: `linux:${bootId()}:1` }));
  const { result, ms } = await writerOutcome(ws);
  assert.equal(result.code, "STORE_BUSY", show(result));
  assert.equal(result.detail?.reason, "WITNESS_LOCK_UNPROVEN");
  assert.ok(ms < 8000 && existsSync(ws.lockPath));
});

test("L3 (Linux) a lock written in another boot (or place) stays held, even when its pid is gone", { skip: LINUX ? false : "Linux only" }, async () => {
  const ws = setup();
  const pid = await deadPid();
  writeFileSync(ws.lockPath, record({ pid, identity: `linux:${bootId()}:1`, place: { ...hostPlace(), boot: "00000000-0000-0000-0000-000000000000" } }));
  const { result } = await writerOutcome(ws);
  assert.equal(result.code, "STORE_BUSY", show(result));
  assert.equal(result.detail?.reason, "WITNESS_LOCK_OTHER_PLACE");
});

test("L4 (Linux) an ended lock whose claim and nested claim are held by ended retirers: bounded STORE_BUSY at the depth limit, nothing removed", { skip: LINUX ? false : "Linux only" }, async () => {
  const ws = setup();
  const pid = await deadPid();
  const lockRecord = JSON.parse(record({ pid, identity: `linux:${bootId()}:1` }));
  writeFileSync(ws.lockPath, JSON.stringify(lockRecord));
  const { dev, ino } = lstatSync(ws.lockPath, { bigint: true });
  const claim = JSON.parse(record({ pid, identity: `linux:${bootId()}:1`, target: { generation: lockRecord.generation, dev: String(dev), ino: String(ino) } }));
  const claimPath = ws.lockPath + ".retire-" + lockRecord.generation;
  writeFileSync(claimPath, JSON.stringify(claim));
  const c = lstatSync(claimPath, { bigint: true });
  writeFileSync(claimPath + ".retire-" + claim.generation, record({ pid, identity: `linux:${bootId()}:1`, target: { generation: claim.generation, dev: String(c.dev), ino: String(c.ino) } }));
  const { result, ms } = await writerOutcome(ws);
  assert.equal(result.code, "STORE_BUSY", show(result));
  assert.equal(result.detail?.reason, "WITNESS_LOCK_RETIRING");
  assert.ok(ms < 8000, "bounded: " + ms);
  assert.ok(existsSync(ws.lockPath) && existsSync(claimPath), "nothing removed");
});

test("W1 (Windows) a held lock: other processes cannot open it (no sharing), but its name can be looked at; the writer finishes normally", { skip: WIN ? false : "Windows only" }, async () => {
  const ws = setup(), go = join(ws.dir, "go");
  const a = start(ws, "a", { edit: { kind: "headRefused", origin: ORIGIN }, hold: go });
  await until(() => existsSync(a.inside), "a inside");
  assert.throws(() => openSync(ws.lockPath, "r"), (e) => ["EBUSY", "EPERM", "EACCES"].includes(e.code), "no sharing");
  assert.ok(lstatSync(ws.lockPath).isFile(), "the name can be examined (attributes only)");
  writeFileSync(go, "");
  await a.ended;
  assert.equal(a.result().ok, true, show(a.result()));
  assert.equal(existsSync(ws.lockPath), false);
});

test("W2 (Windows) a holder killed inside its update: its lock disappears with the process (delete on close), with no other writer acting", { skip: WIN ? false : "Windows only" }, async () => {
  const ws = setup();
  const a = start(ws, "a", { edit: { kind: "headRefused", origin: ORIGIN }, hold: join(ws.dir, "never") });
  await until(() => existsSync(a.inside), "a inside");
  a.cp.kill("SIGKILL");
  await a.ended;
  await until(() => !existsSync(ws.lockPath), "the lock gone", 5000);
  assert.equal(readWitnessState(ws.statePath).witnesses[ORIGIN], undefined, "the killed writer published nothing");
});
