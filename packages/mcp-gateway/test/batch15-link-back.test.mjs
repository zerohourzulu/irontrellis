// Batch 15, design-03 section 2 (EMPTY-LEASE-DESIGN-03.md, sha256 7252f5a2…ccd7; Astra round 2 point 2, S3): a set-aside that
// turns out not to be the judged file is put back WITHOUT replacing anything, for both callers of removeEndedLease (the POSIX
// lease takeover, and an ended guard in the leftover sweep, which also runs on Windows through recover-dead-host):
//   1. link(aside, name): never replaces (EEXIST onto an existing name); 2. the name holds the aside's exact identity, nlink 2;
//   3. the aside still has that identity, and only then is it unlinked; 4. the name: same identity, nlink 1; 5. the folder synced.
// Dispositions: A. the link fails (a successor at the name, or no hard links): the aside is kept and named (W6), the successor
// untouched, and the displaced holder's next check refuses. B. both names left (stopped between 1 and 3): every reader refuses
// (single-link check) and the sweep names the extra name with W7. No command removes either name by itself.
// RED at 48fb0e3a (the rename-back replaces a successor; a forced link failure is never met; the sweep gives the rc.3 leftover
// words for the two-name state). T15 (the successful link-back through the holder's next check) is a control: green before and after.
// Astra round 3 (20261211T222945Z, points 2 to 4), RED at 7eb2ebdc:
// - step 4: after the aside's unlink, a canonical name that is missing, changed or not the same exact one-link file, or a failed
//   folder sync, STOPS: the name is left as it is, the sync is attempted, and the refusal is the distinct HOST_ROLLBACK_INCOMPLETE
//   ("aside removed, restoration could not be verified"): no W6, no W7, no leftover, no deletion advice, no ownership claim.
// - W7 names the ACTUAL canonical file (the lease or the guard) and the specific aside; its "remove only the extra name" step only
//   when both names are verified as one exact regular file with exactly two links (and it says to check again first); otherwise
//   neutral words that keep both for inspection.
import test from "node:test";
import assert from "node:assert/strict";
import fs, { existsSync, linkSync, mkdtempSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { setup } from "./fixtures.mjs";
import { readGatewayConfig } from "../dist/config.js";
import * as ops from "../dist/operations.js";
import * as seams from "#test-seams";
import { tracked } from "./support/tmp.mjs";

const HOST_LEASE = seams.HOST_LEASE ?? {};
const LEASE = "gateway-host.lock.json", GUARD = "gateway-host.lock.json.guard";
const WIN = process.platform === "win32";
const POSIX_ONLY = "POSIX only: the lease takeover sets a lease aside on POSIX; Windows replaces a lease no process holds open (the guard cases run there)";
const W6 = {"message":"A lease file that was set aside could not be put back, because another lease file is now at its name or this file system cannot do it.","nextStep":"Nothing was removed. The file named in leftover is kept. Wait for every gateway and operator command for this storage directory to finish; if the file named in leftover is still there, delete it, then start again."};
/** W7 for a verified pair, per canonical file (the build's constants); the neutral words for a pair that is not verified. */
const W7 = { lease: { message: ops.LEFTOVER_MESSAGE_TWO_NAMES, nextStep: ops.LEFTOVER_NEXT_STEP_TWO_NAMES }, guard: { message: ops.LEFTOVER_MESSAGE_TWO_NAMES_GUARD, nextStep: ops.LEFTOVER_NEXT_STEP_TWO_NAMES_GUARD } };
const PAIR_UNVERIFIED = { lease: { message: ops.LEFTOVER_MESSAGE_PAIR_UNVERIFIED, nextStep: ops.LEFTOVER_NEXT_STEP_PAIR_UNVERIFIED }, guard: { message: ops.LEFTOVER_MESSAGE_PAIR_UNVERIFIED_GUARD, nextStep: ops.LEFTOVER_NEXT_STEP_PAIR_UNVERIFIED } };
test("W7 words (Astra round 3 point 3): each names its canonical file; the verified step says to check again and to remove only the extra name; the unverified step removes nothing", () => {
  assert.match(W7.lease.message, /^gateway-host\.lock\.json and the file named in leftover /);
  assert.match(W7.guard.message, /^gateway-host\.lock\.json\.guard and the file named in leftover /);
  for (const words of [W7.lease, W7.guard]) { assert.match(words.nextStep, /[Cc]heck again/); assert.match(words.nextStep, /delete the file named in leftover \(not gateway-host\.lock\.json(\.guard)?\)/); }
  for (const words of [PAIR_UNVERIFIED.lease, PAIR_UNVERIFIED.guard]) { assert.doesNotMatch(words.nextStep, /delete|remove/i); assert.match(words.nextStep, /inspection/); }
  assert.match(PAIR_UNVERIFIED.guard.message, /gateway-host\.lock\.json\.guard/);
  assert.equal(typeof ops.ROLLBACK_INCOMPLETE_DETAIL, "string");
  assert.doesNotMatch(ops.ROLLBACK_INCOMPLETE_DETAIL, /delete|owns|holds/i, "no deletion advice and no ownership claim");
});
async function storageOf(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "linkback-b15-")))), f = await setup(join(root, "case"));
  t.after(async () => { delete HOST_LEASE.at; try { await f.owner?.close(); } catch { /* closed */ } rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  await f.owner.close();
  const config = readGatewayConfig(f.configFile), storage = config.storage;
  return { storage, lock: join(storage, LEASE), guard: join(storage, GUARD), root, configFile: f.configFile, history: config.historyFile };
}
const ownRecord = (storage, lock) => { const lease = ops.acquireHostLease(storage), record = JSON.parse(readFileSync(lock, "utf8")); lease.release(); return record; };
const gonePid = () => spawnSync(process.execPath, ["-e", "0"]).pid;
const id = (path) => { const s = fs.lstatSync(path, { bigint: true }); return { dev: s.dev, ino: s.ino, nlink: s.nlink }; };
const asides = (storage) => readdirSync(storage).filter((n) => n.startsWith(LEASE + ".ended-"));
const refusal = (error) => error?.code === "HOST_ALREADY_OWNED" ? { code: error.code, ...error.hostOwned } : { raw: error?.code ?? String(error) };
const outcome = (fn) => { try { const lease = fn(); return { outcome: "OWNS", lease }; } catch (error) { return { outcome: "REFUSED", error }; } };
/** A live holder A whose lease is swapped in for the judged (ended) lease after B's judgement: B sets A's lease aside. */
function judgedThenSwapped(t, storage, lock) {
  const own = ownRecord(storage, lock);
  const a = ops.acquireHostLease(storage);
  t.after(() => { try { a.release(); } catch { /* not owned */ } });
  const parked = join(storage, "b15-parked");
  renameSync(lock, parked);
  writeFileSync(lock, JSON.stringify({ ...own, pid: gonePid(), nonce: "nonce-b15-judged" }), { mode: 0o600 });
  const swap = () => { unlinkSync(lock); renameSync(parked, lock); };
  return { a, swap };
}

test("T15 (lease caller), control: a set-aside that is a live holder's lease is linked back; the name holds it again (same identity, nlink 1), the aside is gone, the start refuses, and the holder's NEXT ownership check passes", { skip: WIN && POSIX_ONLY }, async (t) => {
  const { storage, lock } = await storageOf(t);
  const { a, swap } = judgedThenSwapped(t, storage, lock);
  const points = [];
  HOST_LEASE.at = (point) => { points.push(point); if (point === "judged") swap(); };
  const before = (() => { const r = outcome(() => ops.acquireHostLease(storage)); delete HOST_LEASE.at; return r; })();
  assert.equal(before.outcome, "REFUSED");
  assert.ok(points.includes("linked-back"), "the link-back completed (steps 1 to 5): " + points.join(", "));
  assert.equal(refusal(before.error).code, "HOST_ALREADY_OWNED");
  assert.equal(id(lock).nlink, 1n, "one name again");
  assert.deepEqual(asides(storage), [], "the aside is gone");
  assert.doesNotThrow(() => a.assertOwned(), "the holder's next ownership check passes");
});

test("T17 (lease caller), disposition A: a successor at the name when the set-aside goes back (EEXIST): the successor is untouched, the aside is kept and named (W6), the displaced holder's next check refuses", { skip: WIN && POSIX_ONLY }, async (t) => {
  const { storage, lock } = await storageOf(t);
  const { a, swap } = judgedThenSwapped(t, storage, lock);
  const successor = JSON.stringify({ version: "irontrellis-gateway-host/2", host: "b15-successor-host", pid: 1, nonce: "nonce-b15-successor", started: "2026-01-01T00:00:00.000Z", account: "b15" });
  HOST_LEASE.at = (point) => { if (point === "judged") swap(); if (point === "aside") writeFileSync(lock, successor, { mode: 0o600, flag: "wx" }); };
  const r = outcome(() => ops.acquireHostLease(storage));
  delete HOST_LEASE.at;
  assert.equal(r.outcome, "REFUSED");
  const [aside] = asides(storage);
  assert.ok(aside !== undefined, "the aside is kept: " + readdirSync(storage).join(", "));
  assert.deepEqual(refusal(r.error), { code: "HOST_ALREADY_OWNED", ...W6, leftover: aside }, "W6, naming the aside");
  assert.equal(readFileSync(lock, "utf8"), successor, "the successor is untouched");
  assert.equal(id(lock).nlink, 1n);
  assert.throws(() => a.assertOwned(), (error) => error?.code === "HOST_NOT_OWNED", "the displaced holder refuses its next call (it cannot resume)");
});

test("T17 (lease caller), disposition A: a file system without hard links (link fails ENOTSUP, forced): the aside is kept and named (W6); nothing is renamed onto the name", { skip: WIN && POSIX_ONLY }, async (t) => {
  const { storage, lock } = await storageOf(t);
  const { swap } = judgedThenSwapped(t, storage, lock);
  const real = fs.linkSync;
  fs.linkSync = function (from, to, ...rest) { if (basename(String(from)).startsWith(LEASE + ".ended-")) throw Object.assign(new Error("ENOTSUP: operation not supported, link"), { code: "ENOTSUP", syscall: "link" }); return real.call(fs, from, to, ...rest); };
  syncBuiltinESMExports();
  t.after(() => { fs.linkSync = real; syncBuiltinESMExports(); });
  HOST_LEASE.at = (point) => { if (point === "judged") swap(); };
  const r = outcome(() => ops.acquireHostLease(storage));
  delete HOST_LEASE.at;
  fs.linkSync = real; syncBuiltinESMExports();
  const [aside] = asides(storage);
  assert.ok(aside !== undefined, "the aside is kept");
  assert.deepEqual(refusal(r.error), { code: "HOST_ALREADY_OWNED", ...W6, leftover: aside }, "W6, naming the aside");
  assert.equal(existsSync(lock), false, "nothing was put at the name");
});

test("T16, disposition B: the two-name state (the lease and an .ended- name for one file, as a stop between link and unlink leaves it): the start and recover-dead-host refuse with W7 naming the extra name, the holder refuses, nothing is removed; after the operator deletes the extra name the lease reads again", async (t) => {
  const { storage, lock } = await storageOf(t);
  const a = ops.acquireHostLease(storage);
  t.after(() => { try { a.release(); } catch { /* not owned */ } });
  const extra = LEASE + ".ended-" + randomUUID();
  linkSync(lock, join(storage, extra));
  const bytes = readFileSync(lock), identity = id(lock);
  assert.equal(identity.nlink, 2n);
  for (const [label, act] of [["a start", () => ops.acquireHostLease(storage)], ["recover-dead-host", () => ops.recoverDeadHost(storage)]]) {
    const r = outcome(act);
    assert.deepEqual(refusal(r.error), { code: "HOST_ALREADY_OWNED", ...W7.lease, leftover: extra }, label + ": W7 for the lease, naming the extra name");
  }
  assert.throws(() => a.assertOwned(), (error) => error?.code === "HOST_NOT_OWNED", "the holder refuses while two names exist");
  assert.deepEqual(readFileSync(lock), bytes, "nothing removed or changed");
  assert.equal(existsSync(join(storage, extra)), true, "no command removed the extra name");
  unlinkSync(join(storage, extra)); // the operator's step (W7)
  assert.equal(id(lock).nlink, 1n);
  assert.doesNotThrow(() => a.assertOwned(), "the lease reads again (not promised in general; here nothing else changed)");
});

test("T15 (guard caller, every platform), control: an ended guard swapped for a live one after the sweep's judgement is linked back (one name, the aside gone); recover-dead-host refuses naming the guard", async (t) => {
  const { storage, lock, guard } = await storageOf(t);
  const own = ownRecord(storage, lock);
  writeFileSync(guard, JSON.stringify({ ...own, pid: gonePid(), nonce: "nonce-b15-guard-ended" }), { mode: 0o600 });
  const live = JSON.stringify({ ...own, nonce: "nonce-b15-guard-live" });
  HOST_LEASE.at = (point) => { if (point === "guard-judged") { unlinkSync(guard); writeFileSync(guard, live, { mode: 0o600 }); } };
  const r = outcome(() => ops.recoverDeadHost(storage));
  delete HOST_LEASE.at;
  assert.equal(refusal(r.error).leftover, GUARD, "refused, naming the guard: " + JSON.stringify(refusal(r.error)));
  assert.equal(readFileSync(guard, "utf8"), live, "the live guard is back at its name");
  assert.equal(id(guard).nlink, 1n);
  assert.deepEqual(asides(storage), [], "the aside is gone");
});

test("T17 (guard caller, every platform), disposition A: a successor guard at the name when the set-aside goes back: the successor untouched, the aside kept and named (W6)", async (t) => {
  const { storage, lock, guard } = await storageOf(t);
  const own = ownRecord(storage, lock);
  writeFileSync(guard, JSON.stringify({ ...own, pid: gonePid(), nonce: "nonce-b15-guard-ended" }), { mode: 0o600 });
  const live = JSON.stringify({ ...own, nonce: "nonce-b15-guard-live" }), successor = JSON.stringify({ ...own, nonce: "nonce-b15-guard-successor" });
  HOST_LEASE.at = (point) => {
    if (point === "guard-judged") { unlinkSync(guard); writeFileSync(guard, live, { mode: 0o600 }); }
    if (point === "guard-aside") writeFileSync(guard, successor, { mode: 0o600, flag: "wx" });
  };
  const r = outcome(() => ops.recoverDeadHost(storage));
  delete HOST_LEASE.at;
  const [aside] = asides(storage);
  assert.ok(aside !== undefined, "the aside is kept");
  assert.deepEqual(refusal(r.error), { code: "HOST_ALREADY_OWNED", ...W6, leftover: aside }, "W6, naming the aside");
  assert.equal(readFileSync(guard, "utf8"), successor, "the successor guard is untouched");
  assert.equal(readFileSync(join(storage, aside), "utf8"), live, "the set-aside guard is kept as it was");
});

/** Run `act(real)` in place of the first unlink of an .ended- name (the link-back's removal of its aside). */
function atAsideUnlink(t, act) {
  const real = fs.unlinkSync;
  let fired = false;
  fs.unlinkSync = function (target, ...rest) { if (!fired && basename(String(target)).startsWith(LEASE + ".ended-")) { fired = true; return act(() => real.call(fs, target, ...rest)); } return real.call(fs, target, ...rest); };
  syncBuiltinESMExports();
  t.after(() => { fs.unlinkSync = real; syncBuiltinESMExports(); });
  return { fired: () => fired, restore: () => { fs.unlinkSync = real; syncBuiltinESMExports(); } };
}
const rollbackIncomplete = (error) => error?.code === "HOST_ROLLBACK_INCOMPLETE" && error.detail === ops.ROLLBACK_INCOMPLETE_DETAIL && error.hostOwned === undefined;

// "changed": the replacement is written under another name and renamed onto the lease's name, so it exists while the lease's
// file still does and its identity (dev, ino) differs. gate-05b (Linux) wrote it after unlinking the lease: the file system gave
// the new file the freed inode number, so the name held the same identity and step 4, which judges by identity, rightly found
// nothing to stop at; the start then refused the "{}" as class B. That is the identity limit, not a changed name.
for (const [label, change] of [["missing", (lock) => unlinkSync(lock)], ["changed", (lock) => { const next = join(lock, "..", "b15-replacement"); writeFileSync(next, "{}", { mode: 0o600 }); renameSync(next, lock); }]]) {
  test("step 4 (lease caller, Astra round 3 point 2): after the aside's unlink the lease's name is " + label + ": HOST_ROLLBACK_INCOMPLETE; the name is left as it is; no W6, W7 or leftover", { skip: WIN && POSIX_ONLY }, async (t) => {
    const { storage, lock } = await storageOf(t);
    const { swap } = judgedThenSwapped(t, storage, lock);
    HOST_LEASE.at = (point) => { if (point === "judged") swap(); };
    let after, before, afterId;
    const hook = atAsideUnlink(t, (unlink) => { unlink(); before = id(lock); change(lock); after = existsSync(lock) ? readFileSync(lock) : null; afterId = existsSync(lock) ? id(lock) : null; });
    const r = outcome(() => ops.acquireHostLease(storage));
    delete HOST_LEASE.at; hook.restore();
    assert.equal(hook.fired(), true, "setup: the link-back removed its aside");
    if (label === "changed") assert.ok(afterId !== null && (afterId.ino !== before.ino || afterId.dev !== before.dev), "setup: the name holds a file of another identity: " + JSON.stringify({ before, afterId }, (_k, v) => typeof v === "bigint" ? String(v) : v));
    assert.ok(rollbackIncomplete(r.error), "the distinct rollback-incomplete refusal: " + JSON.stringify({ code: r.error?.code, detail: r.error?.detail, hostOwned: r.error?.hostOwned }));
    assert.deepEqual(existsSync(lock) ? readFileSync(lock) : null, after, "the name is left exactly as it was found");
    assert.deepEqual(asides(storage), [], "the aside was removed (what the refusal says)");
  });
}

test("step 4 (guard caller, every platform): after the aside's unlink the guard's name is missing: HOST_ROLLBACK_INCOMPLETE from recover-dead-host; nothing else touched", async (t) => {
  const { storage, lock, guard } = await storageOf(t);
  const own = ownRecord(storage, lock);
  writeFileSync(guard, JSON.stringify({ ...own, pid: gonePid(), nonce: "nonce-b15-guard-ended" }), { mode: 0o600 });
  const live = JSON.stringify({ ...own, nonce: "nonce-b15-guard-live" });
  HOST_LEASE.at = (point) => { if (point === "guard-judged") { unlinkSync(guard); writeFileSync(guard, live, { mode: 0o600 }); } };
  const hook = atAsideUnlink(t, (unlink) => { unlink(); unlinkSync(guard); });
  const r = outcome(() => ops.recoverDeadHost(storage));
  delete HOST_LEASE.at; hook.restore();
  assert.ok(rollbackIncomplete(r.error), "rollback incomplete: " + JSON.stringify({ code: r.error?.code, detail: r.error?.detail }));
  assert.equal(existsSync(guard), false, "the guard's name is left as found (missing)");
});

test("step 5 (lease caller): the folder sync after the aside's unlink fails: HOST_ROLLBACK_INCOMPLETE, not a completed rollback", { skip: WIN && "n/a on Windows: no folder sync there (the guard caller's sync is skipped too)" }, async (t) => {
  const { storage, lock } = await storageOf(t);
  const { swap } = judgedThenSwapped(t, storage, lock);
  HOST_LEASE.at = (point) => { if (point === "judged") { swap(); HOST_LEASE.beforeSync = () => { throw Object.assign(new Error("EIO: forced, folder sync"), { code: "EIO" }); }; } };
  const r = outcome(() => ops.acquireHostLease(storage));
  delete HOST_LEASE.at; delete HOST_LEASE.beforeSync;
  assert.ok(rollbackIncomplete(r.error), JSON.stringify({ code: r.error?.code, detail: r.error?.detail }));
  assert.equal(id(lock).nlink, 1n, "the lease is back with one link: only its confirmation on disk is missing");
});

// The Builder's ruling on addendum 07 (MR-175: a refusal never says "nothing changed" where its code's own row says "possible"):
// a snapshot takes the host lease before its target exists (operations.ts executeSnapshotCase: acquireHostLease), and the lease's
// leftover sweep can stop after a link-back removed its temporary name (HOST_ROLLBACK_INCOMPLETE). RED at 5e7df14f: the snapshot's
// before-target phase states "No snapshot was created." with effect none for every error. Every platform (the guard caller).
test("MR-175, batch 15: a snapshot whose host lease sweep stops after the link-back removed its temporary name (HOST_ROLLBACK_INCOMPLETE, guard caller, every platform) states a possible effect in words, never \"No snapshot was created.\" with effect none; a before-target refusal of its own keeps that sentence", async (t) => {
  const { storage, lock, guard, root, configFile, history } = await storageOf(t);
  const own = ownRecord(storage, lock);
  writeFileSync(guard, JSON.stringify({ ...own, pid: gonePid(), nonce: "nonce-b15-snapshot-guard-ended" }), { mode: 0o600 });
  const live = JSON.stringify({ ...own, nonce: "nonce-b15-snapshot-guard-live" });
  HOST_LEASE.at = (point) => { if (point === "guard-judged") { unlinkSync(guard); writeFileSync(guard, live, { mode: 0o600 }); } };
  const hook = atAsideUnlink(t, (unlink) => { unlink(); unlinkSync(guard); });
  const directory = join(root, "snapshot-target");
  const attempt = ops.attemptSnapshotCase({ historyFile: history, storage, directory, configFile });
  delete HOST_LEASE.at; hook.restore();
  assert.equal(attempt.ok, false, "setup: the snapshot refused");
  assert.ok(rollbackIncomplete(attempt.error), "setup: the lease sweep's link-back stopped at step 4: " + JSON.stringify({ code: attempt.error?.code, detail: attempt.error?.detail }));
  assert.equal(existsSync(directory), false, "setup: before the target");
  const view = attempt.diagnostic;
  assert.equal(view.reason, "HOST_ROLLBACK_INCOMPLETE", JSON.stringify(view));
  assert.doesNotMatch(view.detail, /No snapshot was created\./, "never the before-target 'nothing' sentence: " + view.detail);
  assert.match(view.detail, /The temporary name was removed, but the original name could not be verified\./, "the words say what may have changed: " + view.detail);
  assert.match(view.detail, /[Ss]ome files may have been written/, "the effect is possible: " + view.detail);
  // The ops command's output step writes that view and records its effect from the text it wrote (statedEffect).
  const { writeOpsRefusal } = await import("../dist/ops-refusal-output.js");
  const { Writable } = await import("node:stream");
  const chunks = [], sink = new Writable({ write(chunk, _enc, cb) { chunks.push(Buffer.from(chunk)); cb(); } });
  let exit;
  await writeOpsRefusal(attempt.error, { command: "snapshot", usage: "", snapshotDiagnostic: view, snapshotCompleted: false, stdout: sink, stderr: sink, setExitCode: (c) => { exit = c; } });
  const line = JSON.parse(Buffer.concat(chunks).toString("utf8").trim().split("\n").at(-1));
  assert.equal(exit, 2);
  assert.deepEqual([line.status, line.reason, line.detail], ["REFUSED", "HOST_ROLLBACK_INCOMPLETE", view.detail], "the refusal written is that view");
  // Contrast: a refusal of the snapshot's own before the target (the target exists) still says nothing was created.
  const kept = ops.attemptSnapshotCase({ historyFile: history, storage, directory: join(root, "case"), configFile });
  assert.equal(kept.ok, false);
  assert.equal(kept.diagnostic.reason, "SNAPSHOT_TARGET_INVALID", JSON.stringify(kept.diagnostic));
  assert.match(kept.diagnostic.detail, /No snapshot was created\.$/, "a before-target refusal whose effect is none keeps its sentence: " + kept.diagnostic.detail);
});

for (const caller of ["lease", "guard"]) {
  test("unverified pair (" + caller + " caller, Astra round 3 points 3 and 4): after the link the name does not show exactly two links (a third name made, forced): neutral words naming the canonical file, both names kept, no deletion advice", { skip: caller === "lease" && WIN && POSIX_ONLY }, async (t) => {
    const { storage, lock, guard } = await storageOf(t);
    const real = fs.linkSync, third = join(storage, "b15-third-name");
    fs.linkSync = function (from, to, ...rest) { const r = real.call(fs, from, to, ...rest); if (basename(String(from)).startsWith(LEASE + ".ended-")) real.call(fs, from, third); return r; };
    syncBuiltinESMExports();
    t.after(() => { fs.linkSync = real; syncBuiltinESMExports(); });
    let r;
    if (caller === "lease") {
      const { swap } = judgedThenSwapped(t, storage, lock);
      HOST_LEASE.at = (point) => { if (point === "judged") swap(); };
      r = outcome(() => ops.acquireHostLease(storage));
    } else {
      const own = ownRecord(storage, lock);
      writeFileSync(guard, JSON.stringify({ ...own, pid: gonePid(), nonce: "nonce-b15-guard-ended" }), { mode: 0o600 });
      HOST_LEASE.at = (point) => { if (point === "guard-judged") { unlinkSync(guard); writeFileSync(guard, JSON.stringify({ ...own, nonce: "nonce-b15-guard-live" }), { mode: 0o600 }); } };
      r = outcome(() => ops.recoverDeadHost(storage));
    }
    delete HOST_LEASE.at; fs.linkSync = real; syncBuiltinESMExports();
    const [aside] = asides(storage);
    assert.ok(aside !== undefined, "the aside is kept");
    assert.deepEqual(refusal(r.error), { code: "HOST_ALREADY_OWNED", ...PAIR_UNVERIFIED[caller], leftover: aside }, "neutral words naming the " + caller);
    assert.equal(existsSync(caller === "lease" ? lock : guard), true, "the canonical name is kept");
  });
}

test("T16 (guard caller, every platform), disposition B: the guard and an .ended- name for one file: recover-dead-host refuses with W7 for the GUARD naming the extra name; nothing removed", async (t) => {
  const { storage, lock, guard } = await storageOf(t);
  const own = ownRecord(storage, lock);
  writeFileSync(guard, JSON.stringify({ ...own, nonce: "nonce-b15-guard-two" }), { mode: 0o600 });
  const extra = LEASE + ".ended-" + randomUUID();
  linkSync(guard, join(storage, extra));
  const r = outcome(() => ops.recoverDeadHost(storage));
  assert.deepEqual(refusal(r.error), { code: "HOST_ALREADY_OWNED", ...W7.guard, leftover: extra }, "W7 naming the guard");
  assert.equal(id(guard).nlink, 2n, "nothing removed");
});
