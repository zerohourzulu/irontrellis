// MR-351 row 61 (MR-267, MR-281, MR-308 M5): every gateway consumer that destroys, replaces or trusts a private file or folder
// by its identity also requires that Windows' 64-bit id of that object is exact (windowsInoExact): an object whose id is judged
// inexact counts as another object, so nothing is read as trusted, removed or replaced through it. The judgment is injected per
// object through Core's own record of the helper's verdicts (noteWindowsIdVerdict: check 3 = not the 128-bit id's packing),
// the same module instance the gateway reads; each case has the same object judged exact as its contrast.
// The lease consumers (operations.ts) compare the id and then read the record through readPrivate, whose own check (data.ts)
// would refuse the same inexact object and mask a consumer whose comparison was removed. So there the consumer's comparison
// is what sees the inexact judgment, and the record read sees the object exact (the verdict is reset when node:fs opens that
// file): a refusal then comes from the consumer itself.
// Off Windows the cases run with process.platform reporting "win32" around the consumer (the file system stays POSIX); on
// Windows they run natively. Verdicts are process state: they stay in this file's process.
// Test isolation (P9, 10 Dec 2026): Core keeps the verdicts by "dev:ino" for the life of the process, and the file system hands a
// removed file's inode number to a new file (seen under load: a later test's lease or guard inherited an earlier test's inexact
// verdict and the test failed, about 1-2 runs in 80). So every id a test judges inexact is judged exact again when that test
// ends (afterEach): no inexact verdict outlives its test.
import test, { afterEach } from "node:test";
import assert from "node:assert/strict";
import fs, { existsSync, lstatSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { noteWindowsIdVerdict, windowsInoExact } from "@ramex-labs/irontrellis/platform";
import { setup } from "./fixtures.mjs";
import { readGatewayConfig } from "../dist/config.js";
import { readPrivate, syncPrivateFileAndDirectory } from "../dist/data.js";
import { initializeAccessPolicy } from "../dist/access-policy.js";
import * as ops from "../dist/operations.js";
import * as seams from "#test-seams";
import { tracked } from "./support/tmp.mjs";

const HOST_LEASE = seams.HOST_LEASE ?? {};
const NATIVE = process.platform === "win32";
const INEXACT = Object.freeze({ vol64: "", tagged: false, check: 3 }), EXACT = Object.freeze({ vol64: "", tagged: false, check: 0 });
const GUARD = "gateway-host.lock.json.guard";

/** process.platform reports "win32" from now until the returned restore (a no-op on Windows). */
function fakeWin32() {
  if (NATIVE) return () => {};
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value: "win32" });
  return () => Object.defineProperty(process, "platform", descriptor);
}
async function onWindows(fn) { const restore = fakeWin32(); try { return await fn(); } finally { restore(); } }
/** Record Core's verdict for the object at path, and check that Core now judges it so (the setup took effect). */
const judgedInexact = new Map();
afterEach(() => { for (const [dev, ino] of judgedInexact.values()) noteWindowsIdVerdict(dev, ino, EXACT); judgedInexact.clear(); });
function judge(path, verdict) {
  const s = lstatSync(path, { bigint: true });
  noteWindowsIdVerdict(s.dev.toString(), s.ino.toString(), verdict);
  if (verdict.check !== 0) judgedInexact.set(s.dev + ":" + s.ino, [s.dev.toString(), s.ino.toString()]);
  assert.equal(windowsInoExact(s.dev, s.ino, "win32"), verdict.check === 0, "setup: Core judges " + basename(path) + (verdict.check === 0 ? " exact" : " inexact"));
}
/** When node:fs opens a file that matches, the file's id is judged exact again (the record read after a consumer's comparison). */
function exactWhenOpened(t, match) {
  const original = fs.openSync;
  fs.openSync = function judged(path, ...rest) { if (typeof path === "string" && match(path) && existsSync(path)) judge(path, EXACT); return original.call(this, path, ...rest); };
  syncBuiltinESMExports();
  const restore = () => { if (fs.openSync !== original) { fs.openSync = original; syncBuiltinESMExports(); } };
  t.after(restore);
  return restore;
}
const workspace = (t, prefix) => { const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), prefix)))); t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 })); return dir; };
async function storageOf(t) {
  const root = workspace(t, "winid-"), f = await setup(join(root, "case"));
  t.after(async () => { try { await f.owner?.close(); } catch { /* closed */ } });
  await f.owner.close();
  const storage = readGatewayConfig(f.configFile).storage;
  return { storage, lock: join(storage, "gateway-host.lock.json"), guard: join(storage, GUARD) };
}
/** This process's own lease record (its place), from a lease taken and released. */
function ownRecord(storage, lock) { const lease = ops.acquireHostLease(storage), record = JSON.parse(readFileSync(lock, "utf8")); lease.release(); return record; }
const gonePid = () => spawnSync(process.execPath, ["-e", "0"]).pid;
const codeOf = (fn) => { try { fn(); return "RETURNED"; } catch (error) { return error?.code ?? String(error); } };

test("MR-351 row 61, data.ts readPrivate: a private file whose Windows id is judged inexact is refused; judged exact it is read", async (t) => {
  const file = join(workspace(t, "winid-"), "record.json");
  writeFileSync(file, JSON.stringify({ a: 1 }), { mode: 0o600 });
  await onWindows(() => {
    judge(file, EXACT);
    assert.deepEqual(readPrivate(file), { a: 1 }, "contrast: judged exact, the file is read");
    judge(file, INEXACT);
    assert.throws(() => readPrivate(file), (e) => e.code === "STORAGE_UNAVAILABLE" && e.detail === "changed while being read", "judged inexact, the open file is not the named one");
  });
});

test("MR-351 row 61, data.ts syncPrivateFileAndDirectory: a re-sync refuses a file whose Windows id is judged inexact; judged exact it is synced", async (t) => {
  const file = join(workspace(t, "winid-"), "record.json");
  writeFileSync(file, JSON.stringify({ a: 1 }), { mode: 0o600 });
  await onWindows(() => {
    judge(file, EXACT);
    syncPrivateFileAndDirectory(file);
    judge(file, INEXACT);
    assert.throws(() => syncPrivateFileAndDirectory(file), (e) => e.code === "STORAGE_UNAVAILABLE" && e.detail === "changed while being synced", "judged inexact, the synced file is not the named one");
  });
});

test("MR-351 row 61, access-policy.ts: a policy folder whose Windows id is judged inexact is not current: no denial is written through it and nothing is active; judged exact, the denial is recorded", async (t) => {
  const directory = join(workspace(t, "winid-"), "policy");
  const identity = { issuer: "http://127.0.0.1:8788/realms/test", subject: "alice", clientId: "native", bindingId: "analyst", tokenId: "ticket-1" };
  const policy = initializeAccessPolicy({ directory, issuer: identity.issuer, bindings: [{ bindingId: identity.bindingId, subject: identity.subject, clientId: identity.clientId }] });
  await onWindows(() => {
    judge(join(directory, "policy.json"), EXACT);
    // MR-426 (gate69 pre79): the folder is judged too. An earlier test's verdict can sit on a reused inode (Linux reuses a deleted
    // file's inode at once), so the setup states both objects it depends on instead of inheriting one.
    judge(directory, EXACT);
    assert.equal(policy.isActive(identity), true, "setup: the binding is active");
    const names = readdirSync(directory).sort();
    judge(directory, INEXACT);
    assert.equal(policy.isActive(identity), false, "judged inexact, the folder is not the policy's own: nothing is active");
    assert.throws(() => policy.revokeBinding(identity.bindingId), (e) => e.code === "STORAGE_UNAVAILABLE", "judged inexact, a denial is refused");
    assert.deepEqual(readdirSync(directory).sort(), names, "no denial record was written into the folder");
    judge(directory, EXACT);
    assert.equal(policy.isActive(identity), true, "contrast: judged exact, the same folder is the policy's");
    policy.revokeBinding(identity.bindingId);
    assert.equal(readdirSync(directory).length, names.length + 1, "contrast: judged exact, the denial is recorded");
    assert.equal(policy.isActive(identity), false);
  });
});

test("MR-351 row 61, operations.ts assertOwned: a lease whose Windows id is judged inexact is not this start's: the ownership check and the release refuse and the lease stays; judged exact, it is released", async (t) => {
  const { storage, lock } = await storageOf(t);
  const lease = ops.acquireHostLease(storage), bytes = readFileSync(lock);
  exactWhenOpened(t, (path) => path === lock);
  await onWindows(() => {
    lease.assertOwned();
    judge(lock, INEXACT);
    assert.throws(() => lease.assertOwned(), (e) => e.code === "HOST_NOT_OWNED", "judged inexact, the lease at the name is not this start's");
    judge(lock, INEXACT);
    assert.throws(() => lease.release(), (e) => e.code === "HOST_NOT_OWNED", "and the release refuses");
  });
  assert.deepEqual(readFileSync(lock), bytes, "the lease is neither removed nor replaced");
  await onWindows(() => { judge(lock, EXACT); lease.release(); });
  assert.equal(existsSync(lock), false, "contrast: judged exact, the same lease is released");
});

test("MR-351 row 61, operations.ts takeover guard: recover-dead-host leaves a guard whose Windows id is judged inexact (not provably its own); judged exact, it removes it", async (t) => {
  const { storage, lock, guard } = await storageOf(t);
  assert.equal(existsSync(lock), false, "setup: no lease, so the recovery itself refuses the same way in both arms");
  exactWhenOpened(t, (path) => path === guard);
  t.after(() => { delete HOST_LEASE.at; });
  const arm = async (inexact) => {
    HOST_LEASE.at = (point) => { if (point === "recovering") { assert.equal(existsSync(guard), true, "setup: the guard is taken"); if (inexact) judge(guard, INEXACT); } };
    try { return await onWindows(() => ({ code: codeOf(() => ops.recoverDeadHost(storage)), guardLeft: existsSync(guard) })); } finally { delete HOST_LEASE.at; }
  };
  assert.deepEqual(await arm(false), { code: "ENOENT", guardLeft: false }, "contrast: judged exact, recovery removes its own guard");
  assert.deepEqual(await arm(true), { code: "ENOENT", guardLeft: true }, "judged inexact, the guard is not provably its own: it stays");
  rmSync(guard);
});

test("MR-351 row 61, operations.ts recover-dead-host: a dead holder's lease whose Windows id is judged inexact at the removal is not removed; judged exact, it is", async (t) => {
  const { storage, lock } = await storageOf(t);
  const own = ownRecord(storage, lock), gone = gonePid();
  exactWhenOpened(t, (path) => path === lock);
  const kill = process.kill;
  t.after(() => { process.kill = kill; });
  const arm = (inexact) => {
    writeFileSync(lock, JSON.stringify({ ...own, pid: gone, nonce: "nonce-r61-recover-" + inexact }), { mode: 0o600 });
    const bytes = readFileSync(lock);
    // The holder's pid is checked after the record and its place are read: from there the platform is Windows and, in the
    // inexact arm, the lease's id is judged inexact, for the comparison just before the removal.
    let restore = () => {}, checked = false;
    process.kill = function probed(pid, signal) { if (pid === gone && signal === 0) { checked = true; restore = fakeWin32(); if (inexact) judge(lock, INEXACT); } return kill.call(process, pid, signal); };
    let outcome;
    try { outcome = codeOf(() => ops.recoverDeadHost(storage)); } finally { process.kill = kill; restore(); }
    assert.equal(checked, true, "setup: recovery checked the dead holder's pid");
    return { outcome, lease: existsSync(lock) ? (readFileSync(lock).equals(bytes) ? "UNCHANGED" : "CHANGED") : "REMOVED" };
  };
  assert.deepEqual(arm(false), { outcome: "RETURNED", lease: "REMOVED" }, "contrast: judged exact, the dead holder's lease is removed");
  assert.deepEqual(arm(true), { outcome: "HOST_RECOVERY_UNVERIFIED", lease: "UNCHANGED" }, "judged inexact, the lease is not provably the one judged: it stays");
});

test("MR-351 row 61, operations.ts ended takeover guard: an ended guard set aside whose Windows id is judged inexact is put back and the start refuses naming it; judged exact, it is removed and the start proceeds", async (t) => {
  const { storage, lock, guard } = await storageOf(t);
  const own = ownRecord(storage, lock);
  const aside = (path) => basename(path).startsWith("gateway-host.lock.json.ended-");
  let restore = () => {};
  // The set-aside guard is read only after the comparison: there it is judged exact again, and the platform is restored.
  exactWhenOpened(t, (path) => { if (aside(path)) { restore(); restore = () => {}; } return aside(path); });
  t.after(() => { delete HOST_LEASE.at; });
  const arm = async (inexact) => {
    writeFileSync(guard, JSON.stringify({ ...own, pid: gonePid(), nonce: "nonce-r61-guard-" + inexact }), { mode: 0o600 });
    const bytes = readFileSync(guard);
    let setAside = false;
    HOST_LEASE.at = (point) => {
      if (point !== "guard-aside") return;
      const names = readdirSync(storage).filter((n) => aside(n));
      assert.equal(names.length, 1, "setup: the ended guard is set aside");
      setAside = true; restore = fakeWin32();
      if (inexact) judge(join(storage, names[0]), INEXACT);
    };
    let outcome;
    try {
      const lease = ops.acquireHostLease(storage);
      lease.release(); outcome = { taken: true };
    } catch (error) { outcome = { code: error?.code ?? String(error), leftover: error?.hostOwned?.leftover, ...(error?.hostOwned?.message === undefined ? {} : { message: error.hostOwned.message, nextStep: error.hostOwned.nextStep }) }; }
    finally { restore(); restore = () => {}; delete HOST_LEASE.at; }
    assert.equal(setAside, true, "setup: the start judged the guard ended and set it aside");
    const left = readdirSync(storage).filter((n) => n.startsWith("gateway-host.lock.json"));
    return { outcome, guard: existsSync(guard) ? (readFileSync(guard).equals(bytes) ? "PUT_BACK" : "CHANGED") : "REMOVED", left };
  };
  assert.deepEqual(await arm(false), { outcome: { taken: true }, guard: "REMOVED", left: [] }, "contrast: judged exact, the ended guard is removed and the start takes and releases its lease");
  // Batch 15 (design-03 section 2, the non-replacing link-back; Astra round 3 point 4): judged inexact, the set-aside guard is
  // still not provably the one judged, and it is linked back to its name; the link-back's own check (both names one EXACT file
  // with two links) cannot pass on an inexact id either, so it STOPS with both names, untouched, under the unverified-identity
  // disposition: neutral words naming the guard, no claim that they are one file, no deletion advice. At rc.3 the guard was
  // renamed back and the refusal named the guard; at b9fa8eaf the W7 words (expectation changes, each named in its commit).
  const inexact = await arm(true);
  const extra = inexact.left.find((n) => aside(n));
  assert.deepEqual({ ...inexact, left: [...inexact.left].sort() }, { outcome: { code: "HOST_ALREADY_OWNED", leftover: extra, message: ops.LEFTOVER_MESSAGE_PAIR_UNVERIFIED_GUARD, nextStep: ops.LEFTOVER_NEXT_STEP_PAIR_UNVERIFIED }, guard: "PUT_BACK", left: [GUARD, extra].sort() }, "judged inexact: both names kept, the unverified-identity words, naming the extra name");
  assert.ok(extra !== undefined, "the set-aside name is kept");
  rmSync(join(storage, extra));
  rmSync(guard);
});
