// `irontrellis witness recover-lock`, the checked recovery (WITNESS-STATE-FIX-DESIGN-02 section 4.3; Astra 20261213T001608Z section
// 2: report-only by default, acting only with --confirm-all-stopped; dry run, switched identity, two recoverers, live owner and
// partial cleanup). A new command: these are controls with no equivalent in 1.0.0-rc.3.1 (no red baseline is claimed).
// Astra 20261213T013806Z section 1: the whole related set is looked at first; only an ENDED lock and what positively belongs to
// its generation are removable; a kept or absent lock protects its dependents; ambiguous classes (LEGACY, MALFORMED, NO_PROOF,
// an oversized record) are report-only; another recovery's claim keeps everything; the claim is complete before it is visible.
// Expectation change (named): R1, R2, R4, R5 and R6 used an empty (LEGACY) lock as the removable lock; they now use an ENDED one.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs, { existsSync, mkdtempSync, readdirSync, readFileSync, realpathSync, renameSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { spawn } from "node:child_process";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { setTimeout as sleep } from "node:timers/promises";
import { tracked } from "./support/tmp.mjs";

const { recoverWitnessLock } = await import("../src/witness-lock-recovery.ts");
const { updateWitnessState, readWitnessState, witnessStatePathFor } = await import("../src/witness-state.ts");
const MODULE = new URL("../src/witness-state.ts", import.meta.url).href;
const CHILD = fileURLToPath(new URL("./support/witness-lock-child.mjs", import.meta.url));
const GATES = new URL("./support/fs-gates.mjs", import.meta.url).href;
const POSIX = process.platform !== "win32";
/**
 * Windows: a live holder's lock is held with no sharing from its create (witness-platform W1), so this test never reads it.
 * Its identity and size are looked at instead (lstat needs only attribute access), and its record is the copy its writer's
 * fs gate wrote as it wrote the lock (fs-gates.mjs recordCopy). Astra 20261214T053604Z: native Windows coverage, no skips.
 */
const nameOf = (path) => { const s = fs.lstatSync(path, { bigint: true }); return [s.dev, s.ino, s.size].join(":"); };

function setup() {
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-wrecover-"))));
  const statePath = witnessStatePathFor(join(dir, "history.jsonl"));
  return { dir, statePath, lockPath: statePath + ".lock" };
}
const TEMP = (ws, g) => ws.statePath + ".tmp-" + g;
/** A lock whose holder is proven to have stopped: a writer killed inside its update (POSIX: ENDED). Returns its generation. */
async function endedLock(ws, id = "dead") {
  const env = { ...process.env, W1_FSGATE: JSON.stringify({ id, lockPath: ws.lockPath, statePath: ws.statePath, rules: [] }) };
  const spec = { id, dir: ws.dir, module: MODULE, statePath: ws.statePath, lockPath: ws.lockPath, edit: { kind: "pending", base: 1 }, hold: join(ws.dir, "never") };
  const cp = spawn(process.execPath, ["--experimental-strip-types", "--no-warnings", "--import", GATES, CHILD, JSON.stringify(spec)], { env, stdio: "ignore" });
  const ended = new Promise((resolve) => cp.on("exit", resolve));
  const end = Date.now() + 15000;
  while (!existsSync(join(ws.dir, id + ".inside"))) { if (Date.now() > end) throw new Error("the writer never got in"); await sleep(5); }
  cp.kill("SIGKILL");
  await ended;
  unlinkSync(join(ws.dir, id + ".inside"));
  return JSON.parse(readFileSync(ws.lockPath, "utf8")).generation;
}
/** A writer inside its update (LIVE lock) until `release()`; `rules` gate it elsewhere (fs-gates.mjs). `record`: its lock record as it wrote it (Windows). */
async function liveWriter(ws, id = "live", rules = [], waitFor = id + ".inside") {
  const go = join(ws.dir, id + ".go"), record = join(ws.dir, id + ".record");
  const env = { ...process.env, W1_FSGATE: JSON.stringify({ id, lockPath: ws.lockPath, statePath: ws.statePath, rules, recordCopy: record }) };
  const spec = { id, dir: ws.dir, module: MODULE, statePath: ws.statePath, lockPath: ws.lockPath, edit: { kind: "pending", base: 1 }, hold: go };
  const cp = spawn(process.execPath, ["--experimental-strip-types", "--no-warnings", "--import", GATES, CHILD, JSON.stringify(spec)], { env, stdio: "ignore" });
  const ended = new Promise((resolve) => cp.on("exit", resolve));
  const end = Date.now() + 15000;
  while (!existsSync(join(ws.dir, waitFor))) { if (Date.now() > end) throw new Error("the writer never got there"); await sleep(5); }
  return { go, record, release: async () => { writeFileSync(go, ""); writeFileSync(join(ws.dir, id + ".gate"), ""); await ended; } };
}
/** Every name with its bytes; on Windows a lock held with no sharing (`held`) by its identity and size instead (never read). */
const listing = (dir, held) => readdirSync(dir).sort().map((name) => name + ":" + (!POSIX && held !== undefined && join(dir, name) === held ? "held " + nameOf(held) : readFileSync(join(dir, name)).toString("base64")));
const byName = (report) => Object.fromEntries(report.items.map((item) => [item.name, item]));
/** Wraps one node:fs call for this process (the product's own imports see it), restored after the test. */
function wrap(t, name, make) {
  const real = fs[name];
  fs[name] = make(real);
  syncBuiltinESMExports();
  const restore = () => { if (fs[name] !== real) { fs[name] = real; syncBuiltinESMExports(); } };
  t.after(restore);
  return restore;
}

test("R1 report-only by default: it names what it would remove and changes nothing", async () => {
  const ws = setup();
  const g = POSIX ? await endedLock(ws) : (writeFileSync(ws.lockPath, ""), "0123456789abcdef0123456789abcdef");
  writeFileSync(TEMP(ws, g), "{}");
  const before = listing(ws.dir);
  const report = recoverWitnessLock(ws.statePath);
  assert.deepEqual(listing(ws.dir), before, "nothing changed");
  assert.equal(report.confirmed, false);
  const items = byName(report);
  if (POSIX) {
    assert.equal(items["history.jsonl.witness.json.lock"].kind, "ENDED");
    assert.equal(items["history.jsonl.witness.json.lock"].decision, "WOULD_REMOVE");
    assert.equal(items["history.jsonl.witness.json.tmp-" + g].decision, "WOULD_REMOVE", "its own generation's temporary");
  } else for (const item of report.items) assert.equal(item.decision, "KEPT", "Windows: no checked removal in this release");
});

test("R2 with the confirmation, an ended holder's lock and its own temporary are removed by the checked method; the next update proceeds", { skip: POSIX ? false : "no checked removal on Windows in this release (R8)" }, async () => {
  const ws = setup();
  const g = await endedLock(ws);
  writeFileSync(TEMP(ws, g), "{}");
  const report = recoverWitnessLock(ws.statePath, { confirmAllStopped: true });
  assert.deepEqual(report.items.map((item) => item.decision), ["REMOVED", "REMOVED"], JSON.stringify(report));
  assert.deepEqual(readdirSync(ws.dir), [], "nothing left, no recovery claim either");
  updateWitnessState(ws.statePath, undefined, (doc) => ({ ...doc, pending: [] }));
  assert.ok(readWitnessState(ws.statePath));
});

test("R3 a live holder's lock is kept, even with the confirmation", async () => {
  const ws = setup(), go = join(ws.dir, "go");
  const env = { ...process.env, W1_FSGATE: JSON.stringify({ id: "a", lockPath: ws.lockPath, statePath: ws.statePath, rules: [] }) };
  const spec = { id: "a", dir: ws.dir, module: MODULE, statePath: ws.statePath, lockPath: ws.lockPath, edit: { kind: "pending", base: 1 }, hold: go };
  const cp = spawn(process.execPath, ["--experimental-strip-types", "--no-warnings", "--import", GATES, CHILD, JSON.stringify(spec)], { env, stdio: "ignore" });
  const ended = new Promise((resolve) => cp.on("exit", resolve));
  const end = Date.now() + 15000;
  while (!existsSync(join(ws.dir, "a.inside"))) { if (Date.now() > end) throw new Error("holder never got in"); await sleep(5); }
  // Windows: the held lock is never read here (no sharing; w24r: this read failed EBUSY before the recovery ran).
  const lockBefore = POSIX ? readFileSync(ws.lockPath) : nameOf(ws.lockPath);
  const report = recoverWitnessLock(ws.statePath, { confirmAllStopped: true });
  const item = byName(report)["history.jsonl.witness.json.lock"];
  assert.equal(item.decision, "KEPT", JSON.stringify(item));
  if (POSIX) assert.equal(item.kind, "LIVE");
  else {
    // Expectation change (named; Astra 20261214T053604Z P1): on Windows the recovery's open of the held lock fails EBUSY
    // before the holder can be identified, so the lock is reported NOT_EXAMINED with that error, kept, and Windows has no
    // removal. EBUSY alone does not prove a live writer, so this is never read as LIVE; the product's wording is unchanged.
    assert.equal(item.kind, "NOT_EXAMINED", JSON.stringify(item));
    assert.match(item.reason, /\(EBUSY\)/, "the actual error is named: " + JSON.stringify(item));
    assert.equal(report.removalSupported, false, JSON.stringify(report));
  }
  assert.ok(POSIX ? readFileSync(ws.lockPath).equals(lockBefore) : nameOf(ws.lockPath) === lockBefore, "the live lock is untouched");
  writeFileSync(go, "");
  await ended;
  assert.equal(JSON.parse(readFileSync(join(ws.dir, "a.result.json"), "utf8")).ok, true, "the holder finished normally");
});

test("R4 a file switched at the name between the inspection and the removal is kept", { skip: POSIX ? false : "no checked removal on Windows in this release" }, async (t) => {
  const ws = setup();
  await endedLock(ws);
  let switched = false;
  wrap(t, "openSync", (real) => function (p, ...rest) {
    if (!switched && String(p).includes(".recover-") && rest[0] === "wx") { switched = true; writeFileSync(ws.lockPath + ".other", ""); renameSync(ws.lockPath + ".other", ws.lockPath); }
    return real.call(this, p, ...rest);
  });
  const report = recoverWitnessLock(ws.statePath, { confirmAllStopped: true });
  assert.equal(switched, true, "guard: the file was switched during the recovery");
  const item = byName(report)["history.jsonl.witness.json.lock"];
  assert.equal(item.decision, "KEPT", JSON.stringify(item));
  assert.match(item.reason, /changed while it was being checked/);
  assert.ok(existsSync(ws.lockPath), "the switched-in file is still there");
  assert.deepEqual(readdirSync(ws.dir).filter((n) => n.includes(".recover-")), [], "its claim was removed");
});

test("R5 two recoveries of one file: only one acts on it", { skip: POSIX ? false : "no checked removal on Windows in this release" }, async (t) => {
  const ws = setup();
  await endedLock(ws);
  let inner;
  // Another recovery starts right after this one holds its claim (the claim's link into place).
  wrap(t, "linkSync", (real) => function (from, to) {
    const r = real.call(this, from, to);
    if (inner === undefined && /\.recover-\d+-\d+$/.test(String(to))) { inner = null; inner = recoverWitnessLock(ws.statePath, { confirmAllStopped: true }); }
    return r;
  });
  const outer = recoverWitnessLock(ws.statePath, { confirmAllStopped: true });
  const innerItems = byName(inner);
  const innerItem = innerItems["history.jsonl.witness.json.lock"];
  assert.ok(innerItem !== undefined, "inner: " + JSON.stringify(inner) + " outer: " + JSON.stringify(outer));
  assert.equal(innerItem.decision, "KEPT", JSON.stringify(innerItem));
  assert.match(innerItem.reason, /another recovery/);
  const claimItem = Object.values(innerItems).find((item) => item.role === "recovery-claim");
  assert.equal(claimItem?.decision, "KEPT", "the other recovery's claim is kept while it runs: " + JSON.stringify(claimItem));
  assert.equal(claimItem?.kind, "LIVE");
  assert.equal(byName(outer)["history.jsonl.witness.json.lock"].decision, "REMOVED", JSON.stringify(outer));
  assert.deepEqual(readdirSync(ws.dir), [], "nothing left");
});

test("R6 a removal that fails keeps that file and says why; the others are still removed", { skip: POSIX ? false : "no checked removal on Windows in this release" }, async (t) => {
  const ws = setup();
  const g = await endedLock(ws);
  const temp = TEMP(ws, g);
  writeFileSync(temp, "{}");
  wrap(t, "unlinkSync", (real) => function (p) { if (String(p) === temp) throw Object.assign(new Error("EACCES: gated"), { code: "EACCES" }); return real.call(this, p); });
  const report = recoverWitnessLock(ws.statePath, { confirmAllStopped: true });
  const items = byName(report);
  assert.equal(items["history.jsonl.witness.json.tmp-" + g].decision, "KEPT");
  assert.match(items["history.jsonl.witness.json.tmp-" + g].reason, /could not be removed \(EACCES\)/);
  assert.equal(items["history.jsonl.witness.json.lock"].decision, "REMOVED");
  assert.deepEqual(readdirSync(ws.dir), ["history.jsonl.witness.json.tmp-" + g], "only the file it could not remove is left (no claim)");
});

test("R7 a link at the lock's name is never touched", (t) => {
  const ws = setup();
  try { symlinkSync(join(ws.dir, "elsewhere"), ws.lockPath); } catch (error) { t.skip("this account cannot create a symbolic link here (" + error.code + ")"); return; }
  const report = recoverWitnessLock(ws.statePath, { confirmAllStopped: true });
  const item = byName(report)["history.jsonl.witness.json.lock"];
  assert.equal(item.decision, "KEPT");
  assert.equal(item.kind, "NOT_REGULAR");
  assert.ok(fs.lstatSync(ws.lockPath).isSymbolicLink(), "the link is still there");
});

test("R9 a name this release does not write is reported and kept, even with the confirmation (no ownership from a name)", () => {
  const ws = setup();
  writeFileSync(ws.lockPath + ".stale-123-4", "");
  const report = recoverWitnessLock(ws.statePath, { confirmAllStopped: true });
  const item = byName(report)["history.jsonl.witness.json.lock.stale-123-4"];
  assert.equal(item?.decision, "KEPT", JSON.stringify(report));
  assert.equal(item.kind, "UNKNOWN_NAME");
  assert.ok(existsSync(ws.lockPath + ".stale-123-4"));
});

test("R8 Windows: every leftover is reported and kept (no checked removal in this release)", { skip: POSIX ? "Windows only" : false }, () => {
  const ws = setup();
  writeFileSync(ws.lockPath, "");
  const report = recoverWitnessLock(ws.statePath, { confirmAllStopped: true });
  assert.equal(report.removalSupported, false);
  assert.deepEqual(report.items.map((item) => item.decision), ["KEPT"]);
  assert.ok(existsSync(ws.lockPath));
});

test("R10 a live writer: its own generation's side-file temporary is held with its lock, never removable, even with the confirmation", async () => {
  const ws = setup();
  const w = await liveWriter(ws);
  try {
    // Windows: the generation is the live writer's own record as it wrote it (its gate's copy): the held lock is never read.
    const g = JSON.parse(readFileSync(POSIX ? ws.lockPath : w.record, "utf8")).generation;
    assert.match(g, /^[0-9a-f]{32}$/, "guard: the live writer's own generation");
    writeFileSync(TEMP(ws, g), "{}"); // the temporary its publication writes next
    const before = listing(ws.dir, ws.lockPath);
    for (const confirmAllStopped of [false, true]) {
      const items = byName(recoverWitnessLock(ws.statePath, { confirmAllStopped }));
      assert.equal(items["history.jsonl.witness.json.lock"].decision, "KEPT");
      assert.equal(items["history.jsonl.witness.json.tmp-" + g].decision, "KEPT", "never WOULD_REMOVE or REMOVED: " + JSON.stringify(items));
      assert.match(items["history.jsonl.witness.json.tmp-" + g].reason, /its lock is kept/);
    }
    assert.deepEqual(listing(ws.dir, ws.lockPath), before, "nothing changed");
  } finally { await w.release(); }
});

test("R11 a live writer mid-publication of its lock (the temporary made, the link not yet): held, never removable", { skip: POSIX ? false : "POSIX publication" }, async () => {
  const ws = setup();
  const w = await liveWriter(ws, "pub", [{ on: "before-link-lock", action: "wait", marker: join(ws.dir, "pub.atlink"), gate: join(ws.dir, "pub.gate") }], "pub.atlink");
  try {
    assert.equal(existsSync(ws.lockPath), false, "guard: the lock name is not linked yet");
    const temp = readdirSync(ws.dir).find((n) => /\.lock\.new-[0-9a-f]{32}$/.test(n));
    assert.ok(temp, "guard: its lock temporary exists");
    const before = listing(ws.dir);
    for (const confirmAllStopped of [false, true]) {
      const item = byName(recoverWitnessLock(ws.statePath, { confirmAllStopped }))[temp];
      assert.equal(item?.decision, "KEPT", JSON.stringify(item));
      assert.equal(item.kind, "LIVE", "held: its writer runs");
    }
    assert.deepEqual(listing(ws.dir), before, "nothing changed");
  } finally { await w.release(); }
});

test("R12 a lone side-file temporary (either naming) next to no lock is kept: nothing associates it with a stopped writer", () => {
  const ws = setup();
  writeFileSync(ws.statePath + ".tmp-123-4", "{}");
  writeFileSync(TEMP(ws, "0123456789abcdef0123456789abcdef"), "{}");
  const report = recoverWitnessLock(ws.statePath, { confirmAllStopped: true });
  for (const item of report.items) assert.equal(item.decision, "KEPT", JSON.stringify(item));
  assert.equal(readdirSync(ws.dir).length, 2);
});

test("R13 ambiguous locks are report-only, even with the confirmation: empty (LEGACY), not a record (MALFORMED), no proof, longer than a record", () => {
  const none = { version: "irontrellis-witness-lock/2", generation: "0123456789abcdef0123456789abcdef", proof: "none", host: "h", place: { platform: process.platform, machine: "none", boot: "none", pidNamespace: "none", timeNamespace: "none" }, pid: 1, createdAt: 1 };
  for (const [kind, body] of [["LEGACY", ""], ["MALFORMED", "{not a record"], ["NO_PROOF", JSON.stringify(none)], ["OVERSIZED", "x".repeat(5000)]]) {
    const ws = setup();
    writeFileSync(ws.lockPath, body);
    writeFileSync(TEMP(ws, "0123456789abcdef0123456789abcdef"), "{}");
    const items = byName(recoverWitnessLock(ws.statePath, { confirmAllStopped: true }));
    assert.equal(items["history.jsonl.witness.json.lock"].decision, "KEPT", kind + ": " + JSON.stringify(items));
    if (POSIX) assert.equal(items["history.jsonl.witness.json.lock"].kind, kind);
    assert.equal(items["history.jsonl.witness.json.tmp-0123456789abcdef0123456789abcdef"].decision, "KEPT", kind + ": its dependents are kept too");
    assert.equal(readFileSync(ws.lockPath, "utf8"), body);
  }
});

test("R14 next to an ended lock, only its own generation's files go: another generation's temporary stays", { skip: POSIX ? false : "no checked removal on Windows in this release" }, async () => {
  const ws = setup();
  const g = await endedLock(ws);
  const other = "f".repeat(32);
  writeFileSync(TEMP(ws, g), "{}");
  writeFileSync(TEMP(ws, other), "{}");
  const items = byName(recoverWitnessLock(ws.statePath, { confirmAllStopped: true }));
  assert.equal(items["history.jsonl.witness.json.tmp-" + g].decision, "REMOVED");
  assert.equal(items["history.jsonl.witness.json.lock"].decision, "REMOVED");
  assert.equal(items["history.jsonl.witness.json.tmp-" + other].decision, "KEPT");
  assert.deepEqual(readdirSync(ws.dir), ["history.jsonl.witness.json.tmp-" + other]);
});

test("R15 another recovery's live claim keeps everything (quiescence includes other recovery tools)", { skip: POSIX ? false : "no checked removal on Windows in this release" }, async () => {
  const ws = setup();
  const g = await endedLock(ws);
  writeFileSync(TEMP(ws, g), "{}");
  const place = (await import("../src/process-place.ts")).hostPlace();
  writeFileSync(ws.lockPath + ".recover-1-2", JSON.stringify({ version: "irontrellis-witness-recovery-claim/1", pid: process.pid, host: (await import("node:os")).hostname(), place, target: { dev: "1", ino: "2" }, createdAt: Date.now() }));
  const report = recoverWitnessLock(ws.statePath, { confirmAllStopped: true });
  for (const item of report.items) assert.equal(item.decision, "KEPT", JSON.stringify(item));
  assert.equal(readdirSync(ws.dir).length, 3, "nothing removed");
});

test("R16 more names than one run looks at: nothing is removed and the report says the set is incomplete", { skip: POSIX ? false : "no checked removal on Windows in this release" }, async () => {
  const ws = setup();
  const g = await endedLock(ws);
  for (let i = 0; i < 1001; i += 1) writeFileSync(ws.statePath + ".tmp-" + i + "-1", "");
  const report = recoverWitnessLock(ws.statePath, { confirmAllStopped: true });
  assert.equal(report.truncated, true);
  assert.equal(report.complete, false);
  assert.equal(report.items.filter((item) => item.decision !== "KEPT").length, 0, "nothing removed from an incomplete set");
  assert.ok(existsSync(ws.lockPath));
  void g;
});

test("R17 the recovery claim is complete before it is visible: short writes still make a whole claim; a failed write or link leaves no claim and removes nothing", { skip: POSIX ? false : "no checked removal on Windows in this release" }, async (t) => {
  {
    const ws = setup();
    await endedLock(ws);
    const restore = wrap(t, "writeSync", (real) => function (fd, buffer, offset, length, position) {
      if (Buffer.isBuffer(buffer) && buffer.toString("utf8", 0, 60).includes("irontrellis-witness-recovery-claim")) return real.call(this, fd, buffer, offset, Math.min(length, 7), position);
      return real.call(this, fd, buffer, offset, length, position);
    });
    const report = recoverWitnessLock(ws.statePath, { confirmAllStopped: true });
    restore();
    assert.equal(byName(report)["history.jsonl.witness.json.lock"].decision, "REMOVED", "short writes continue: " + JSON.stringify(report));
  }
  for (const [call, code] of [["writeSync", "ENOSPC"], ["linkSync", "EIO"]]) {
    const ws = setup();
    await endedLock(ws);
    const before = listing(ws.dir);
    const restore = wrap(t, call, (real) => function (...args) {
      const hit = call === "writeSync" ? Buffer.isBuffer(args[1]) && args[1].toString("utf8", 0, 60).includes("irontrellis-witness-recovery-claim") : /\.recover-\d+-\d+$/.test(String(args[1]));
      if (hit) throw Object.assign(new Error(code + ": gated"), { code });
      return real.apply(this, args);
    });
    let report, thrown;
    try { report = recoverWitnessLock(ws.statePath, { confirmAllStopped: true }); } catch (error) { thrown = error; }
    restore();
    assert.equal(thrown, undefined, call + ": reported, not thrown: " + thrown);
    assert.equal(byName(report)["history.jsonl.witness.json.lock"].decision, "KEPT", call + ": " + JSON.stringify(report));
    assert.deepEqual(listing(ws.dir), before, call + ": nothing removed, no claim or part left");
  }
});

test("R18 a side-file temporary larger than a lock record is compared as a whole: a change past the first 4097 bytes keeps it", { skip: POSIX ? false : "no checked removal on Windows in this release" }, async (t) => {
  const ws = setup();
  const g = await endedLock(ws);
  const temp = TEMP(ws, g);
  writeFileSync(temp, "a".repeat(10000));
  let changed = false;
  wrap(t, "openSync", (real) => function (p, ...rest) {
    if (!changed && String(p).includes(".recover-") && rest[0] === "wx") { changed = true; fs.writeFileSync(temp, "a".repeat(9000) + "b".repeat(1000)); }
    return real.call(this, p, ...rest);
  });
  const items = byName(recoverWitnessLock(ws.statePath, { confirmAllStopped: true }));
  assert.equal(changed, true, "guard: changed in place (same inode) during the recovery");
  assert.equal(items["history.jsonl.witness.json.tmp-" + g].decision, "KEPT", JSON.stringify(items));
  assert.ok(existsSync(temp));
});

test("R19 a recovery claim without its target, or whose target is not the inode its name gives, is never ended: it is kept and keeps the set", { skip: POSIX ? false : "no checked removal on Windows in this release" }, async () => {
  const { hostname } = await import("node:os");
  const place = (await import("../src/process-place.ts")).hostPlace();
  for (const [label, target] of [["no target", undefined], ["another inode", { dev: "9", ino: "9" }]]) {
    const ws = setup();
    const g = await endedLock(ws);
    writeFileSync(TEMP(ws, g), "{}");
    // A claim by a process that has ended (pid 1 is never this test's; on macOS and Linux kill(1, 0) is EPERM, so use a reaped pid).
    const dead = await (async () => { const cp = spawn(process.execPath, ["-e", ""], { stdio: "ignore" }); await new Promise((r) => cp.on("exit", r)); return cp.pid; })();
    writeFileSync(ws.lockPath + ".recover-1-2", JSON.stringify({ version: "irontrellis-witness-recovery-claim/1", pid: dead, host: hostname(), place, ...(target === undefined ? {} : { target }), createdAt: 1 }));
    const report = recoverWitnessLock(ws.statePath, { confirmAllStopped: true });
    const items = byName(report);
    assert.equal(items["history.jsonl.witness.json.lock.recover-1-2"].decision, "KEPT", label + ": " + JSON.stringify(items));
    for (const item of report.items) assert.equal(item.decision, "KEPT", label + ": nothing is removed beside it: " + JSON.stringify(item));
  }
});

test("R20 a retirement claim whose recorded target is not the generation its name gives is not associated with that generation", { skip: POSIX ? false : "no checked removal on Windows in this release" }, async () => {
  const ws = setup();
  const g = await endedLock(ws);
  const lockRecord = JSON.parse(readFileSync(ws.lockPath, "utf8"));
  // An ended retirer's claim named after this generation but recording another target.
  const claim = { ...lockRecord, generation: "e".repeat(32), target: { generation: "d".repeat(32), dev: "1", ino: "2" } };
  writeFileSync(ws.lockPath + ".retire-" + g, JSON.stringify(claim));
  const items = byName(recoverWitnessLock(ws.statePath));
  assert.equal(items["history.jsonl.witness.json.lock.retire-" + g].decision, "KEPT", JSON.stringify(items));
});

test("R21 a retirement claim supplies proof only when its name, target generation and target identity agree with the actual parent: a contradictory claim and the temporary it would vouch for are kept", { skip: POSIX ? false : "no checked removal on Windows in this release" }, async () => {
  // Astra 20261213T041451Z item 1: the association was built before the claim was validated.
  const h = "a".repeat(32), other = "d".repeat(32);
  for (const label of ["another generation, wrong target inode", "the lock's inode, another parent generation", "writer generation matches the name, target does not"]) {
    const ws = setup();
    const g = await endedLock(ws);
    const lockRecord = JSON.parse(readFileSync(ws.lockPath, "utf8"));
    const st = (await import("node:fs")).statSync(ws.lockPath, { bigint: true });
    const lockId = { dev: String(st.dev), ino: String(st.ino) };
    writeFileSync(TEMP(ws, h), "{}");
    const claim = label.startsWith("another generation") ? { ...lockRecord, generation: "e".repeat(32), target: { generation: h, dev: "9", ino: "9" } }
      : label.startsWith("the lock's inode") ? { ...lockRecord, generation: "e".repeat(32), target: { generation: h, ...lockId } }
      : { ...lockRecord, generation: h, target: { generation: other, ...lockId } };
    writeFileSync(ws.lockPath + ".retire-" + h, JSON.stringify(claim));
    const items = byName(recoverWitnessLock(ws.statePath));
    assert.notEqual(g, h, "guard: the lock is of another generation");
    assert.equal(items["history.jsonl.witness.json.lock.retire-" + h].decision, "KEPT", label + ": " + JSON.stringify(items));
    const temp = Object.values(items).find((item) => item.role === "state-temporary" && item.name.includes(h));
    assert.equal(temp?.decision, "KEPT", label + ": the temporary of the claimed generation is kept: " + JSON.stringify(items));
  }
});

test("R22 a recovery claim must be in the exact form the writer emits: a leading-zero inode number or a part file whose pid is not the record's keeps it (and the set)", { skip: POSIX ? false : "no checked removal on Windows in this release" }, async () => {
  // Astra 20261213T041451Z item 2.
  const { hostname } = await import("node:os");
  const place = (await import("../src/process-place.ts")).hostPlace();
  const dead = await (async () => { const cp = spawn(process.execPath, ["-e", ""], { stdio: "ignore" }); await new Promise((r) => cp.on("exit", r)); return cp.pid; })();
  for (const [label, suffix, target] of [["leading zero", ".recover-01-2", { dev: "01", ino: "2" }], ["part pid", ".recover-1-2.part-" + (dead + 7) + "-0123456789abcdef", { dev: "1", ino: "2" }]]) {
    const ws = setup();
    await endedLock(ws);
    writeFileSync(ws.lockPath + suffix, JSON.stringify({ version: "irontrellis-witness-recovery-claim/1", pid: dead, host: hostname(), place, target, createdAt: 1 }));
    const report = recoverWitnessLock(ws.statePath);
    const items = byName(report);
    assert.equal(items["history.jsonl.witness.json.lock" + suffix]?.decision, "KEPT", label + ": " + JSON.stringify(items));
    for (const item of report.items) assert.equal(item.decision, "KEPT", label + ": nothing is removable beside it: " + JSON.stringify(item));
  }
});
