// Crash boundaries of the witness side file's lock (WITNESS-STATE-FIX-DESIGN-02 section 13; Astra 20261213T000307Z: split by
// mechanism, exclusion and data retention asserted independently of leftover removal). A writer process ends itself (SIGKILL)
// at an exact point through the fs gate preload; the next writer must get in, and no update reported as done may be lost.
// POSIX cases (link publication, Linux claims) run on Linux and macOS; the Windows case runs on Windows only.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { setup, start, until, show, ORIGIN } from "./support/witness-writers.mjs";
const { readWitnessState } = await import("../src/witness-state.ts");
const { recoverWitnessLock } = await import("../src/witness-lock-recovery.ts");
const POSIX = process.platform !== "win32";
const RETIRES = process.platform === "darwin" || process.platform === "linux";
const leftovers = (ws) => readdirSync(ws.dir).filter((n) => n.startsWith("history.jsonl.witness.json.")).sort();
async function killedAt(ws, id, on, spec = {}, phase = []) {
  const w = start(ws, id, { edit: { kind: "headRefused", origin: ORIGIN }, ...spec }, [{ on, action: "kill" }]);
  const end = await w.ended;
  // POSIX: the gate's SIGKILL of its own process is reported as that signal. Windows: libuv ends a process that signals itself
  // with SIGKILL by TerminateProcess with exit code 1, and the parent reports a signal only for a kill it sent (the bounding
  // timer's cp.kill would show SIGKILL), so a self-kill ends as code 1, signal null. Exit code 1 alone proves nothing (Astra
  // 20261214T053604Z): the gate's marker, its place in the writer's own record of events and the missing result below are the
  // evidence of the phase, on every platform.
  if (POSIX) assert.equal(end.signal, "SIGKILL", id + " ended at the gate " + on + ": " + show(end));
  else assert.deepEqual({ code: end.code, signal: end.signal }, { code: 1, signal: null }, id + " ended at the gate " + on + " (Windows self-kill): " + show(end));
  // The kill is the gate's own, at this very point: its marker is in the observer log, with no gate timeout (the bounding timer of
  // witness-writers.mjs also sends SIGKILL, so the signal alone proves nothing; Astra 20261213T020553Z).
  const log = existsSync(ws.observer) ? readFileSync(ws.observer, "utf8") : "";
  assert.ok(log.split("\n").some((l) => l.startsWith(id + " gate-kill " + on)), id + " was ended by the gate " + on + ": " + JSON.stringify(log));
  assert.equal(log.includes(id + " gate-timeout"), false, id + ": no gate timed out");
  // The marker is the writer's last event (nothing ran after the gate), it never wrote a result, and the events before it are
  // exactly the phase the gate is meant to be in (`phase`: the writer's own events up to the gate, in order).
  const own = log.split("\n").filter((l) => l.startsWith(id + " ")).map((l) => l.slice(id.length + 1));
  assert.ok(own.at(-1)?.startsWith("gate-kill " + on), id + ": the gate's kill is its last event: " + show(own));
  assert.equal(w.result().code, "NO_RESULT", id + ": it never finished its update: " + show(w.result()));
  assert.deepEqual(own.filter((e) => phase.includes(e.split(" ")[0])).map((e) => e.split(" ")[0]), phase, id + ": its events before the gate: " + show(own));
  return w;
}
async function nextWriterGetsIn(ws, id = "b") {
  const b = start(ws, id, { edit: { kind: "policy", origin: ORIGIN } });
  const end = await b.ended;
  assert.equal(b.result().ok, true, "the next writer gets in: " + show(b.result()));
  assert.ok(end.ms < 8000, "promptly: " + end.ms);
  assert.ok(readWitnessState(ws.statePath).policy !== undefined, "its update is there");
  return b;
}

test("C1 (POSIX) a writer that ends before its lock is linked into place leaves only its temporary file: exclusion is intact, the next writer gets in, and the checked recovery reports the temporary", { skip: RETIRES ? false : "the POSIX link publication" }, async () => {
  const ws = setup();
  await killedAt(ws, "a", "before-link-lock");
  assert.equal(existsSync(ws.lockPath), false, "no lock was published");
  await nextWriterGetsIn(ws);
  const temps = leftovers(ws).filter((n) => /\.lock\.new-[0-9a-f]{32}$/.test(n));
  assert.equal(temps.length, 1, "the dead writer's temporary file is left: " + leftovers(ws));
  const item = recoverWitnessLock(ws.statePath).items.find((i) => i.name === temps[0]);
  assert.equal(item?.decision, "WOULD_REMOVE", show(item));
});

test("C2 (POSIX) a writer that ends after its lock is linked but before its temporary name is removed: the next writer retires both names of that one file and gets in", { skip: RETIRES ? false : "the POSIX link publication" }, async () => {
  const ws = setup();
  await killedAt(ws, "a", "after-link-lock");
  assert.ok(existsSync(ws.lockPath), "guard: the dead writer's lock is there");
  await nextWriterGetsIn(ws);
  assert.deepEqual(leftovers(ws), [], "the lock and its temporary name (the same inode) are gone");
});

test("C3 a writer that ends after its replace, before its release: its published update is kept, and the next writer gets in", async () => {
  const ws = setup();
  await killedAt(ws, "a", "after-publish-lock", {}, ["inside", "changed", "publish"]);
  assert.equal(readWitnessState(ws.statePath).witnesses[ORIGIN]?.headRefused?.code, "HEAD_REFUSED_BY_TEST", "its update was published");
  if (!POSIX) assert.equal(existsSync(ws.lockPath), false, "Windows: delete on close removed the lock with the process");
  await nextWriterGetsIn(ws);
  assert.equal(readWitnessState(ws.statePath).witnesses[ORIGIN]?.headRefused?.code, "HEAD_REFUSED_BY_TEST", "and it is still there");
});

test("C4 (Linux) a retirer that ends holding its claim: the next writer retires the claim one level deep, then the lock, and gets in", { skip: process.platform === "linux" ? false : "Linux retirement claims" }, async () => {
  const ws = setup();
  const a = start(ws, "a", { edit: { kind: "headRefused", origin: ORIGIN }, hold: join(ws.dir, "never") });
  await until(() => existsSync(a.inside), "a inside");
  a.cp.kill("SIGKILL");
  await a.ended;
  await killedAt(ws, "r", "after-link-claim", { edit: { kind: "pending", base: 1 } });
  assert.ok(leftovers(ws).some((n) => /\.lock\.retire-[0-9a-f]{32}$/.test(n)), "guard: the dead retirer's claim is there");
  await nextWriterGetsIn(ws);
});

test("C5 (Linux) a retirer that ends after removing the dead lock, before removing its claim: the next writer gets in; the claim is left and reported", { skip: process.platform === "linux" ? false : "Linux retirement claims" }, async () => {
  const ws = setup();
  const a = start(ws, "a", { edit: { kind: "headRefused", origin: ORIGIN }, hold: join(ws.dir, "never") });
  await until(() => existsSync(a.inside), "a inside");
  a.cp.kill("SIGKILL");
  await a.ended;
  await killedAt(ws, "r", "after-unlink-lock", { edit: { kind: "pending", base: 1 } });
  await nextWriterGetsIn(ws);
  const claims = leftovers(ws).filter((n) => /\.lock\.retire-[0-9a-f]{32}$/.test(n));
  assert.equal(claims.length, 1, "the dead retirer's claim is left: " + leftovers(ws));
  assert.equal(recoverWitnessLock(ws.statePath).items.find((i) => i.name === claims[0])?.decision, "WOULD_REMOVE");
});

test("C6 (Windows) a writer that ends while writing its lock record: the kernel deletes the partial lock with the process, and the next writer gets in", { skip: POSIX ? "Windows only" : false }, async () => {
  const ws = setup();
  // Inside the acquisition: before its change ran, before anything was published.
  await killedAt(ws, "a", "before-write-lock", {}, []);
  const own = readFileSync(ws.observer, "utf8").split("\n").filter((l) => l.startsWith("a "));
  assert.equal(own.some((l) => /^a (inside|changed|publish)$/.test(l)), false, "it ended while it was taking the lock: " + show(own));
  await until(() => !existsSync(ws.lockPath), "delete on close", 5000);
  await nextWriterGetsIn(ws);
});

test("C7 (POSIX) a writer that ends half-way through writing the side file's temporary: the side file keeps its last complete update, the next writer gets in, and the half-written temporary is reported", { skip: POSIX ? false : "POSIX publication" }, async () => {
  const ws = setup();
  const first = start(ws, "first", { edit: { kind: "policy", origin: ORIGIN } });
  await first.ended;
  assert.equal(first.result().ok, true, "guard: a complete first update: " + show(first.result()));
  const before = readFileSync(ws.statePath, "utf8");
  await killedAt(ws, "a", "partial-write-state");
  assert.equal(readFileSync(ws.statePath, "utf8"), before, "the side file is the last complete update, untouched");
  const temps = leftovers(ws).filter((n) => /\.tmp-[0-9a-f]{32}$/.test(n));
  assert.equal(temps.length, 1, "the half-written temporary is left: " + show(leftovers(ws)));
  await nextWriterGetsIn(ws);
  const report = recoverWitnessLock(ws.statePath);
  assert.ok(report.items.some((i) => i.name === temps[0]), "the recovery reports it: " + show(report.items));
});
