// The witness side file's lock (WITNESS-STATE-FIX-DESIGN-02; Astra 20261212T230525Z, 20261213T000307Z, 20261213T001608Z).
// Before: witness-state.ts:278 removed a lock whose modification time was more than 10 s old, with no check of its holder,
// and :287 released by name. A second writer could enter while the first was still inside, and one update was lost
// (gate69/item17/WITNESS-OLD-LENIENCY.md). Each test runs real writers in separate processes (support/witness-lock-child.mjs)
// with an fs gate preload (support/fs-gates.mjs) that holds or fails chosen calls and logs, in order, when each writer is
// inside its update, publishes the side file and releases the lock. Every edit is a real field of the side file.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { appendFileSync, existsSync, mkdtempSync, readFileSync, realpathSync, unlinkSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { Worker } from "node:worker_threads";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { setTimeout as sleep } from "node:timers/promises";
import { tracked } from "./support/tmp.mjs";

const { readWitnessState, witnessStatePathFor } = await import("../src/witness-state.ts");
const MODULE = new URL("../src/witness-state.ts", import.meta.url).href;
const CHILD = fileURLToPath(new URL("./support/witness-lock-child.mjs", import.meta.url));
const GATES = new URL("./support/fs-gates.mjs", import.meta.url).href;
const KEY = "w1.example+16a07cbd+ARERERERERERERERERERERERERERERERERERERERERER";
const ORIGIN = "w1.example";
/** Recovery of a dead holder's lock is proven only on macOS (flock) and Linux (pid and start time); Windows deletes it itself. */
const RETIRES = process.platform === "darwin" || process.platform === "linux";
const POSIX = process.platform !== "win32";

function setup() {
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-wlock-"))));
  const statePath = witnessStatePathFor(join(dir, "history.jsonl"));
  return { dir, statePath, lockPath: statePath + ".lock", observer: join(dir, "observer.log") };
}
/** Starts one writer process. `rules` go to the fs gate preload. The writer is killed if it runs longer than `boundMs`. */
function start(ws, id, spec = {}, rules = []) {
  const full = { id, dir: ws.dir, module: MODULE, statePath: ws.statePath, lockPath: ws.lockPath, observer: ws.observer, ...spec };
  const env = { ...process.env, W1_FSGATE: JSON.stringify({ id, observer: ws.observer, lockPath: ws.lockPath, statePath: ws.statePath, rules }) };
  const cp = spawn(process.execPath, ["--experimental-strip-types", "--no-warnings", "--import", GATES, CHILD, JSON.stringify(full)], { env, stdio: ["ignore", "ignore", "pipe"] });
  let stderr = "";
  cp.stderr.on("data", (chunk) => { stderr += chunk; });
  const begun = performance.now();
  const bound = setTimeout(() => { cp.kill("SIGKILL"); }, spec.boundMs ?? 20000);
  const ended = new Promise((resolve) => cp.on("exit", (code, signal) => { clearTimeout(bound); resolve({ code, signal, stderr, ms: performance.now() - begun }); }));
  const resultFile = join(ws.dir, id + ".result.json");
  return { cp, ended, result: () => (existsSync(resultFile) ? JSON.parse(readFileSync(resultFile, "utf8")) : { ok: false, code: "NO_RESULT" }), inside: join(ws.dir, id + ".inside") };
}
async function until(condition, what, ms = 15000) {
  const end = Date.now() + ms;
  while (!condition()) { if (Date.now() > end) throw new Error("timed out waiting for " + what); await sleep(5); }
}
function events(ws) {
  if (!existsSync(ws.observer)) return [];
  return readFileSync(ws.observer, "utf8").split("\n").filter((l) => l !== "").map((line) => { const at = line.indexOf(" "); return { id: line.slice(0, at), ev: line.slice(at + 1) }; });
}
/** Pairs of writers that were inside at the same time: a tenure runs from a writer's "inside" to its next "unlock" (or "killed"). */
function overlaps(list) {
  const open = new Set(), found = [];
  for (const { id, ev } of list) {
    if (ev === "inside") { for (const other of open) if (other !== id) found.push(other + " was inside when " + id + " entered"); open.add(id); }
    else if ((ev === "unlock" || ev === "killed") && open.has(id)) open.delete(id);
  }
  return found;
}
const contended = (ws, id) => events(ws).some((e) => e.id === id && e.ev.startsWith("contended "));
/** Kills a writer inside its update (it cannot write a result) and records that its tenure ended. */
async function kill(ws, writer, id) {
  writer.cp.kill("SIGKILL");
  const end = await writer.ended;
  appendFileSync(ws.observer, id + " killed\n");
  assert.equal(end.signal, "SIGKILL", "the writer was killed, not ended by itself");
}
const show = (value) => JSON.stringify(value);

test("T1 a live holder whose lock looks older than 10 s stays exclusive: the second writer waits, and both updates survive", async () => {
  const ws = setup(), go = join(ws.dir, "a.go");
  const a = start(ws, "a", { edit: { kind: "headRefused", origin: ORIGIN }, hold: go, backdate: true });
  await until(() => existsSync(a.inside), "a inside");
  const b = start(ws, "b", { edit: { kind: "policy", origin: ORIGIN } });
  const bEnd = await b.ended;
  writeFileSync(go, "");
  await a.ended;
  assert.deepEqual(overlaps(events(ws)), [], "no two writers inside at once");
  assert.equal(a.result().ok, true, show(a.result()));
  assert.equal(b.result().ok, false, "b must not get in while a holds the lock: " + show(b.result()));
  assert.equal(b.result().code, "STORE_BUSY", show(b.result()));
  assert.ok(contended(ws, "b"), "b met a's lock (positive evidence of contention)");
  assert.ok(bEnd.ms < 8000 && bEnd.signal === null, "b ended by itself within its budget: " + show(bEnd));
  const again = start(ws, "b2", { edit: { kind: "policy", origin: ORIGIN } });
  await again.ended;
  assert.equal(again.result().ok, true, show(again.result()));
  const doc = readWitnessState(ws.statePath);
  assert.equal(doc.witnesses[ORIGIN]?.headRefused?.code, "HEAD_REFUSED_BY_TEST", "a's head refusal survives");
  assert.equal(doc.policy?.witnesses[0]?.verifierKey, KEY, "b's policy survives");
});

test("T2 concurrent writers that stall with an old-looking lock: every accepted update is in the file on reopen, and no refused one", async () => {
  const ws = setup();
  const writers = [0, 1, 2].map((k) => start(ws, "w" + k, { edit: { kind: "pending", base: 100 * (k + 1) }, repeat: 6, backdate: true, stallMs: 40, collect: true }));
  const ends = await Promise.all(writers.map((w) => w.ended));
  assert.deepEqual(overlaps(events(ws)), [], "no two writers inside at once");
  const accepted = [];
  for (const [k, w] of writers.entries()) {
    const r = w.result();
    assert.equal(r.ok, true, "w" + k + " failed other than busy: " + show(r) + " " + ends[k].stderr);
    for (const i of r.accepted) accepted.push(100 * (k + 1) + i);
  }
  assert.ok(writers.some((_, k) => contended(ws, "w" + k)), "the writers did meet each other's locks");
  assert.ok(accepted.length >= 6, "the writers made progress: " + accepted.length + " accepted");
  const positions = readWitnessState(ws.statePath).pending.map((item) => item.head.position).sort((x, y) => x - y);
  assert.deepEqual(positions, accepted.sort((x, y) => x - y), "exactly the accepted pending statements are there (a busy update wrote nothing)");
});

test("T3 the lock of a holder that was killed inside its update is recovered at once, without waiting for its age", async () => {
  const ws = setup();
  const a = start(ws, "a", { edit: { kind: "headRefused", origin: ORIGIN }, hold: join(ws.dir, "never") });
  await until(() => existsSync(a.inside), "a inside");
  await kill(ws, a, "a");
  const b = start(ws, "b", { edit: { kind: "policy", origin: ORIGIN } });
  const bEnd = await b.ended;
  assert.equal(b.result().ok, true, "the next writer gets in: " + show(b.result()));
  assert.ok(bEnd.ms < 8000, "promptly: " + bEnd.ms);
  assert.equal(readWitnessState(ws.statePath).policy?.witnesses[0]?.verifierKey, KEY);
  assert.equal(readWitnessState(ws.statePath).witnesses[ORIGIN], undefined, "the killed writer published nothing");
  assert.equal(existsSync(ws.lockPath), false, "released");
});

test("T4 two writers that find the same dead holder's lock: only one gets in at a time, and neither removes the other's lock", { skip: RETIRES ? false : "no automatic recovery on this platform (Windows deletes a dead holder's lock itself)" }, async () => {
  const ws = setup();
  const a = start(ws, "a", { edit: { kind: "headRefused", origin: ORIGIN }, hold: join(ws.dir, "never") });
  await until(() => existsSync(a.inside), "a inside");
  await kill(ws, a, "a");
  const past = new Date(Date.now() - 11000);
  utimesSync(ws.lockPath, past, past);
  const r1go = join(ws.dir, "r1.go"), r1paused = join(ws.dir, "r1.paused"), r2go = join(ws.dir, "r2.go");
  const r1 = start(ws, "r1", { edit: { kind: "pending", base: 10 } }, [{ on: "unlink-lock", nth: 1, action: "wait", gate: r1go, marker: r1paused }]);
  await until(() => existsSync(r1paused), "r1 about to remove the dead lock");
  const r2 = start(ws, "r2", { edit: { kind: "pending", base: 20 }, hold: r2go });
  await until(() => existsSync(r2.inside) || contended(ws, "r2"), "r2 inside, or r2 meeting the lock");
  await sleep(300);
  // r2 can be inside already only by taking the lock r1 is about to remove (the defect). Then it stays inside while r1 moves on.
  const r2First = existsSync(r2.inside);
  writeFileSync(r1go, "");
  if (r2First) await until(() => existsSync(r1.inside) || existsSync(join(ws.dir, "r1.result.json")), "r1 moving on");
  // Otherwise, once the dead lock is gone either writer may create the next one: whichever enters first, the other waits for it.
  else await until(() => existsSync(r1.inside) || existsSync(r2.inside), "one of them entering");
  writeFileSync(r2go, "");
  await Promise.all([r1.ended, r2.ended]);
  assert.deepEqual(overlaps(events(ws)), [], "no two writers inside at once");
  assert.equal(r1.result().ok, true, show(r1.result()) + " " + show(events(ws)));
  assert.equal(r2.result().ok, true, show(r2.result()) + " " + show(events(ws)));
  const positions = readWitnessState(ws.statePath).pending.map((item) => item.head.position).sort((x, y) => x - y);
  assert.deepEqual(positions, [10, 20], "both updates are there");
});

test("T5 a holder whose lock was removed under it does not remove its successor's lock and does not report success", { skip: POSIX ? false : "Windows refuses to remove a lock its holder keeps open" }, async () => {
  const ws = setup();
  const hgo = join(ws.dir, "h.go"), hpaused = join(ws.dir, "h.paused"), sgo = join(ws.dir, "s.go");
  const h = start(ws, "h", { edit: { kind: "headRefused", origin: ORIGIN } }, [{ on: "after-publish-lock", action: "wait", gate: hgo, marker: hpaused }]);
  await until(() => existsSync(hpaused), "h published and about to release");
  unlinkSync(ws.lockPath); // removed outside the protocol (by hand, or by an older release)
  const s = start(ws, "s", { edit: { kind: "policy", origin: ORIGIN }, hold: sgo });
  await until(() => existsSync(s.inside), "s inside");
  const successor = readFileSync(ws.lockPath);
  writeFileSync(hgo, "");
  await h.ended;
  assert.ok(existsSync(ws.lockPath) && readFileSync(ws.lockPath).equals(successor), "the successor's lock is still in place after h's release");
  assert.equal(h.result().ok, false, "h lost its lock before its release: never a success: " + show(h.result()));
  assert.equal(h.result().code, "WITNESS_STATE_CONFLICT", show(h.result()));
  assert.equal(h.result().detail?.phase, "release");
  assert.equal(h.result().detail?.publication, "replaced");
  writeFileSync(sgo, "");
  await s.ended;
  assert.equal(s.result().ok, true, show(s.result()));
});

for (const [label, content] of [["an empty lock (as releases up to rc.3.1 write)", ""], ["a lock with an unreadable record", "{not a record"]]) {
  test("T7 " + label + ", an hour old, is held: never removed for its age", async () => {
    const ws = setup();
    writeFileSync(ws.lockPath, content);
    const past = new Date(Date.now() - 3600000);
    utimesSync(ws.lockPath, past, past);
    const b = start(ws, "b", { edit: { kind: "policy", origin: ORIGIN } });
    const end = await b.ended;
    assert.ok(existsSync(ws.lockPath) && readFileSync(ws.lockPath, "utf8") === content, "the lock is untouched");
    assert.equal(existsSync(ws.statePath), false, "nothing was written");
    assert.equal(b.result().ok, false, show(b.result()));
    assert.equal(b.result().code, "STORE_BUSY", show(b.result()));
    assert.ok(end.ms < 8000 && end.signal === null, show(end));
  });
}

test("T8 a cleanup that keeps failing is bounded: the writer ends by itself within its budget", { skip: RETIRES ? false : "no automatic recovery on this platform" }, async () => {
  const ws = setup();
  const a = start(ws, "a", { edit: { kind: "headRefused", origin: ORIGIN }, hold: join(ws.dir, "never") });
  await until(() => existsSync(a.inside), "a inside");
  await kill(ws, a, "a");
  const past = new Date(Date.now() - 11000);
  utimesSync(ws.lockPath, past, past);
  const b = start(ws, "b", { edit: { kind: "policy", origin: ORIGIN }, boundMs: 9000 }, [{ on: "unlink-lock", action: "throw", code: "EACCES", every: true }]);
  const end = await b.ended;
  assert.equal(end.signal, null, "b ended by itself (the test's 9 s bound did not have to kill it): " + show(end));
  assert.ok(end.ms < 8000, "within its budget: " + end.ms);
  assert.equal(b.result().ok, false, show(b.result()));
  assert.ok(existsSync(ws.lockPath), "the lock it could not remove is still there");
});

test("T11 a remembered split-view alarm survives a concurrent update of the same witness's answer and checkpoint", async () => {
  const ws = setup(), go = join(ws.dir, "a.go");
  const a = start(ws, "a", { edit: { kind: "splitView", origin: ORIGIN }, hold: go, backdate: true });
  await until(() => existsSync(a.inside), "a inside");
  const b = start(ws, "b", { edit: { kind: "latestCheckpoint", origin: ORIGIN } });
  await b.ended;
  writeFileSync(go, "");
  await a.ended;
  if (!b.result().ok) { const again = start(ws, "b2", { edit: { kind: "latestCheckpoint", origin: ORIGIN } }); await again.ended; assert.equal(again.result().ok, true, show(again.result())); }
  assert.deepEqual(overlaps(events(ws)), [], "no two writers inside at once");
  const entry = readWitnessState(ws.statePath).witnesses[ORIGIN];
  assert.equal(entry?.splitView?.message, "split view seen by a", "the alarm survives");
  assert.equal(entry?.latest?.head?.position, 5, "the answer survives");
  assert.equal(entry?.checkpoint?.size, 6, "the checkpoint survives");
});

test("T13 a worker thread that ends inside its update while its process lives: macOS and Windows end the tenure with the descriptor; Linux keeps it held (same live process)", async () => {
  // Astra 20261213T001608Z section 1: with default descriptor tracking, Node closes a worker's descriptors when it ends, so the
  // macOS flock (and the Windows handle) are released; the Linux proof is the process, which still runs. Tracking is not disabled.
  const ws = setup();
  const flag = new SharedArrayBuffer(8);
  const worker = new Worker(new URL("./support/witness-lock-worker.mjs", import.meta.url), { workerData: { module: MODULE, statePath: ws.statePath, flag } });
  worker.on("error", () => { /* terminated */ });
  const view = new Int32Array(flag);
  await until(() => Atomics.load(view, 0) === 1, "the worker inside its update");
  assert.ok(existsSync(ws.lockPath), "guard: the worker holds the lock");
  await worker.terminate();
  const { updateWitnessState } = await import("../src/witness-state.ts");
  let failure;
  try { updateWitnessState(ws.statePath, undefined, (doc) => ({ ...doc, pending: [] })); } catch (error) { failure = error; }
  if (process.platform === "linux") {
    assert.equal(failure?.code, "STORE_BUSY", "Linux: the same live process identity stays held: " + String(failure?.message));
    assert.ok(existsSync(ws.lockPath), "the lock is kept");
  } else {
    assert.equal(failure, undefined, "the worker's tenure ended with its descriptor: " + String(failure?.message));
    assert.equal(existsSync(ws.lockPath), false, "released");
  }
});
