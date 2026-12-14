// Mixed versions M1-M7 (WITNESS-STATE-FIX-DESIGN-02 section 4; Astra 20261213T000307Z and 001608Z): the REAL witness writer of
// IronTrellis 1.0.0-rc.3.1 (test/fixtures/rc31-witness-writer: the built closure of e4ba9ee6, frozen, with its manifest) beside
// this release's. Mixed writing is UNSUPPORTED (the switch must be quiescent): these are observations of what happens, not
// guarantees. Each asserts the new side's own rules: it never removes an older writer's lock for its age, never reports
// success after losing ownership, and reads and writes the same side-file format.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { appendFileSync, existsSync, mkdtempSync, readdirSync, readFileSync, realpathSync, utimesSync, writeFileSync , unlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { setTimeout as sleep } from "node:timers/promises";
import { tracked } from "./support/tmp.mjs";

const NEW = new URL("../src/witness-state.ts", import.meta.url).href;
const FIXTURE = fileURLToPath(new URL("./fixtures/rc31-witness-writer/", import.meta.url));
const OLD = pathToFileURL(join(FIXTURE, "built", "witness-state.js")).href;
const CHILD = fileURLToPath(new URL("./support/witness-lock-child.mjs", import.meta.url));
const GATES = new URL("./support/fs-gates.mjs", import.meta.url).href;
const { readWitnessState, witnessStatePathFor } = await import("../src/witness-state.ts");
const { recoverWitnessLock } = await import("../src/witness-lock-recovery.ts");
const old = await import(OLD);
const POSIX = process.platform !== "win32";
const ORIGIN = "w1.example";

function setup() {
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-wmixed-"))));
  const statePath = witnessStatePathFor(join(dir, "history.jsonl"));
  return { dir, statePath, lockPath: statePath + ".lock", observer: join(dir, "observer.log") };
}
function start(ws, id, module, spec = {}, rules = []) {
  const full = { id, dir: ws.dir, module, statePath: ws.statePath, lockPath: ws.lockPath, observer: ws.observer, ...spec };
  const env = { ...process.env, W1_FSGATE: JSON.stringify({ id, observer: ws.observer, lockPath: ws.lockPath, statePath: ws.statePath, rules }) };
  const cp = spawn(process.execPath, ["--experimental-strip-types", "--no-warnings", "--import", GATES, CHILD, JSON.stringify(full)], { env, stdio: ["ignore", "ignore", "pipe"] });
  const begun = performance.now();
  const bound = setTimeout(() => cp.kill("SIGKILL"), spec.boundMs ?? 20000);
  const ended = new Promise((resolve) => cp.on("exit", (code, signal) => { clearTimeout(bound); resolve({ code, signal, ms: performance.now() - begun }); }));
  const resultFile = join(ws.dir, id + ".result.json");
  return { cp, ended, inside: join(ws.dir, id + ".inside"), result: () => (existsSync(resultFile) ? JSON.parse(readFileSync(resultFile, "utf8")) : { ok: false, code: "NO_RESULT" }) };
}
async function until(condition, what, ms = 15000) {
  const end = Date.now() + ms;
  while (!condition()) { if (Date.now() > end) throw new Error("timed out waiting for " + what); await sleep(5); }
}
function overlaps(ws) {
  if (!existsSync(ws.observer)) return [];
  const open = new Set(), found = [];
  for (const line of readFileSync(ws.observer, "utf8").split("\n").filter(Boolean)) {
    const at = line.indexOf(" "), id = line.slice(0, at), ev = line.slice(at + 1);
    if (ev === "inside") { for (const o of open) if (o !== id) found.push(o + "+" + id); open.add(id); }
    else if ((ev === "unlock" || ev === "killed") && open.has(id)) open.delete(id);
  }
  return found;
}
const show = (v) => JSON.stringify(v);

test("fixture: the frozen rc.3.1 writer is the e4ba9ee6 build, byte for byte, as its manifest lists", () => {
  const manifest = JSON.parse(readFileSync(join(FIXTURE, "manifest.json"), "utf8"));
  assert.equal(manifest.sourceCommit, "e4ba9ee6af9a86d732c2d63fe1dfc8665da58b19");
  for (const [name, sha] of Object.entries(manifest.files)) assert.equal(createHash("sha256").update(readFileSync(join(FIXTURE, "built", name))).digest("hex"), sha, name);
  assert.match(readFileSync(join(FIXTURE, "built", "witness-state.js"), "utf8"), /LOCK_STALE_MS = 10_?000/, "guard: it is the writer with the 10 s rule");
});

test("M1 an rc.3.1 writer meets a live lock of this release: it waits and gives up (STORE_BUSY); no overlap", async () => {
  const ws = setup(), go = join(ws.dir, "a.go");
  const a = start(ws, "a", NEW, { edit: { kind: "headRefused", origin: ORIGIN }, hold: go });
  await until(() => existsSync(a.inside), "a inside");
  const o = start(ws, "o", OLD, { edit: { kind: "policy", origin: ORIGIN } });
  await o.ended;
  writeFileSync(go, "");
  await a.ended;
  assert.deepEqual(overlaps(ws), [], "no overlap");
  assert.equal(o.result().code, "STORE_BUSY", show(o.result()));
  assert.equal(a.result().ok, true);
});

test("M2 this release meets a live rc.3.1 lock: held as LEGACY (STORE_BUSY); after the old writer is done both updates are there", async () => {
  const ws = setup(), go = join(ws.dir, "o.go");
  const o = start(ws, "o", OLD, { edit: { kind: "headRefused", origin: ORIGIN }, hold: go });
  await until(() => existsSync(o.inside), "old inside");
  const n = start(ws, "n", NEW, { edit: { kind: "policy", origin: ORIGIN } });
  await n.ended;
  writeFileSync(go, "");
  await o.ended;
  assert.deepEqual(overlaps(ws), [], "no overlap");
  assert.equal(n.result().code, "STORE_BUSY", show(n.result()));
  assert.equal(n.result().detail?.reason, "WITNESS_LOCK_LEGACY");
  const again = start(ws, "n2", NEW, { edit: { kind: "policy", origin: ORIGIN } });
  await again.ended;
  assert.equal(again.result().ok, true, show(again.result()));
  const doc = readWitnessState(ws.statePath);
  assert.equal(doc.witnesses[ORIGIN]?.headRefused?.code, "HEAD_REFUSED_BY_TEST");
  assert.ok(doc.policy !== undefined);
});

test("M3 an rc.3.1 writer killed inside its update leaves an empty lock: never removed for its age, and the checked recovery reports it for removal by hand (LEGACY is report-only)", async () => {
  const ws = setup();
  const o = start(ws, "o", OLD, { edit: { kind: "headRefused", origin: ORIGIN }, hold: join(ws.dir, "never") });
  await until(() => existsSync(o.inside), "old inside");
  o.cp.kill("SIGKILL");
  await o.ended;
  const past = new Date(Date.now() - 3600000);
  utimesSync(ws.lockPath, past, past);
  const n = start(ws, "n", NEW, { edit: { kind: "policy", origin: ORIGIN } });
  await n.ended;
  assert.equal(n.result().code, "STORE_BUSY", show(n.result()));
  assert.equal(n.result().detail?.reason, "WITNESS_LOCK_LEGACY");
  assert.ok(existsSync(ws.lockPath), "never removed for its age");
  if (!POSIX) return; // Windows: no checked removal in this release (witness-lock-recovery R8)
  // Expectation change (named; Astra 20261213T013806Z section 1): an empty lock names no owner, so the checked recovery keeps
  // it even with the confirmation and says to remove it by hand once every writer has stopped; the operator then does.
  const report = recoverWitnessLock(ws.statePath, { confirmAllStopped: true });
  const lockItem = report.items.find((i) => i.role === "lock");
  assert.equal(lockItem?.decision, "KEPT", show(report));
  assert.match(lockItem.reason, /remove it by hand/);
  assert.ok(existsSync(ws.lockPath));
  unlinkSync(ws.lockPath); // the operator, every writer stopped
  const after = start(ws, "n3", NEW, { edit: { kind: "policy", origin: ORIGIN } });
  await after.ended;
  assert.equal(after.result().ok, true, show(after.result()));
});

test("M4 an rc.3.1 writer meets the lock of a dead holder of this release: it waits while the lock looks fresh; on POSIX it applies its own 10 s rule (observation)", async () => {
  const ws = setup();
  const a = start(ws, "a", NEW, { edit: { kind: "headRefused", origin: ORIGIN }, hold: join(ws.dir, "never") });
  await until(() => existsSync(a.inside), "a inside");
  a.cp.kill("SIGKILL");
  await a.ended;
  appendFileSync(ws.observer, "a killed\n");
  if (!POSIX) {
    // Windows: delete on close removed the dead holder's lock; the old writer just proceeds.
    assert.equal(existsSync(ws.lockPath), false, "delete on close");
    const o = start(ws, "o", OLD, { edit: { kind: "policy", origin: ORIGIN } });
    await o.ended;
    assert.equal(o.result().ok, true, show(o.result()));
    return;
  }
  const fresh = start(ws, "o1", OLD, { edit: { kind: "policy", origin: ORIGIN } });
  await fresh.ended;
  assert.equal(fresh.result().code, "STORE_BUSY", "a fresh-looking lock holds the old writer: " + show(fresh.result()));
  const past = new Date(Date.now() - 11000);
  utimesSync(ws.lockPath, past, past);
  const stale = start(ws, "o2", OLD, { edit: { kind: "policy", origin: ORIGIN } });
  await stale.ended;
  assert.equal(stale.result().ok, true, "observation: the old writer removes a lock it judges stale by age: " + show(stale.result()));
});

test("M5 the side-file format is unchanged: each release reads what the other writes", () => {
  const ws = setup();
  old.updateWitnessState(ws.statePath, undefined, (doc) => ({ ...doc, witnesses: { [ORIGIN]: { url: "https://w1.example/", verifierKey: "w1.example+16a07cbd+ARERERERERERERERERERERERERERERERERERERERERER", registered: true, splitView: { detectedAt: 1, message: "old" } } } }));
  assert.equal(readWitnessState(ws.statePath).witnesses[ORIGIN].splitView.message, "old");
  return import(NEW).then(({ updateWitnessState: write }) => {
    write(ws.statePath, undefined, (doc) => ({ ...doc, pending: [{ kind: "statement", head: { hash: "0x" + "1".repeat(64), position: 3, canonicalTime: 3 } }] }));
    const seen = old.readWitnessState(ws.statePath);
    assert.equal(seen.pending[0].head.position, 3);
    assert.equal(seen.witnesses[ORIGIN].splitView.message, "old");
    assert.equal(seen.version, "irontrellis-witness-state/1");
  });
});

test("M6 an rc.3.1 writer and a stalled holder of this release: the new holder never reports success after losing ownership (observation of an unsupported mix)", async () => {
  const ws = setup(), go = join(ws.dir, "h.go");
  const h = start(ws, "h", NEW, { edit: { kind: "headRefused", origin: ORIGIN }, hold: go, backdate: true });
  await until(() => existsSync(h.inside), "h inside");
  const o = start(ws, "o", OLD, { edit: { kind: "policy", origin: ORIGIN } });
  if (!POSIX) {
    // Windows (Astra 20261214T053604Z; known issue 134): the old writer cannot remove a lock held with no sharing, and may keep
    // retrying past its own timeout while the holder runs (w24r: it waited out the holder's 20 s bound). So the holder is not
    // left waiting for it: after a few seconds the holder is let go, then both end. What is required is sequential success in
    // the recorded completion order: the holder's update completes, its lock is released, and only then does the old writer
    // get in and complete. Nothing is claimed about the old writer's timeout, its CPU use or overlap beyond that order.
    // The order is read from events written while each writer holds the lock ("inside" when its change runs, "publish" right
    // after its replace), never from the lines written after a release, which may land after the next writer's first line.
    await sleep(3000);
    const oBefore = o.result();
    writeFileSync(go, "");
    await h.ended;
    await o.ended;
    assert.equal(h.result().ok, true, show(h.result()));
    assert.equal(o.result().ok, true, "the old writer completes after the holder: " + show(o.result()) + " (its result when the holder was let go: " + show(oBefore) + ")");
    const events = readFileSync(ws.observer, "utf8").split("\n").filter(Boolean);
    const at = (line) => events.indexOf(line);
    const order = ["h inside", "h publish", "o inside", "o publish"];
    assert.ok(order.every((line) => at(line) >= 0) && order.every((line, i) => i === 0 || at(order[i - 1]) < at(line)), "recorded completion order " + order.join(" < ") + ": " + show(events));
    const doc = readWitnessState(ws.statePath);
    assert.equal(doc.witnesses[ORIGIN]?.headRefused?.code, "HEAD_REFUSED_BY_TEST", "the holder's update is kept");
    assert.ok(doc.policy !== undefined, "and the old writer's after it");
    return;
  }
  await o.ended;
  writeFileSync(go, "");
  await h.ended;
  // The old writer took the lock by its 10 s rule and published (unsupported). The new holder sees its lock or the side file
  // changed and refuses: WITNESS_STATE_CONFLICT, never success.
  assert.equal(o.result().ok, true, "observation: the old writer stole the lock: " + show(o.result()));
  assert.equal(h.result().ok, false, show(h.result()));
  assert.equal(h.result().code, "WITNESS_STATE_CONFLICT", show(h.result()));
});

test("M7 leftovers of this release do not block an rc.3.1 writer, and it leaves them alone", async () => {
  const ws = setup();
  const names = [".lock.new-0123456789abcdef0123456789abcdef", ".lock.retire-0123456789abcdef0123456789abcdef", ".tmp-0123456789abcdef0123456789abcdef"].map((s) => ws.statePath + s);
  for (const name of names) writeFileSync(name, "leftover");
  const o = start(ws, "o", OLD, { edit: { kind: "policy", origin: ORIGIN } });
  await o.ended;
  assert.equal(o.result().ok, true, show(o.result()));
  for (const name of names) assert.equal(readFileSync(name, "utf8"), "leftover", name);
  assert.ok(readdirSync(ws.dir).includes("history.jsonl.witness.json"));
});
