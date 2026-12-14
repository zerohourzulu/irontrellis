// Batch 15, the takeover guard's create (Astra 20261211T213015Z point 3): takeGuard (operations.ts) creates
// gateway-host.lock.json.guard through durableCreate, so through Core's openNewFileAtName. Its refusals:
//   EEXIST (a confirmed name conflict): the guard's leftover refusal, naming the file (as at rc.3)
//   ELOOP nameState MISMATCH (another file confirmed at the name, 4c3ea390): a name conflict, refused as EEXIST is (the guard's
//     leftover refusal, naming the file and, when its record can be read, its holder)
//   ELOOP nameState UNEXAMINED (ownership of the name cannot be established right after the create): the guard's own fixed
//     NOT_ESTABLISHED refusal, naming the file in leftover, the failed look's error kept as cause; nothing written, nothing
//     removed (no permission to reclaim a guard)
//   ELOOP LINK (strayTarget, a link at the name), and any other error: left raw, as Core or the system gave them
// The guard is taken by recover-dead-host on every platform, and by a POSIX start that finds a lease. Before this commit,
// cases (b) and (c) ended in the raw ELOOP.
import test from "node:test";
import assert from "node:assert/strict";
import fs, { existsSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { setup } from "./fixtures.mjs";
import { readGatewayConfig } from "../dist/config.js";
import * as ops from "../dist/operations.js";
import { tracked } from "./support/tmp.mjs";

const LEASE = "gateway-host.lock.json", GUARD = "gateway-host.lock.json.guard";
const WIN = process.platform === "win32";
async function storageOf(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "guard-b15-")))), f = await setup(join(root, "case"));
  t.after(async () => { try { await f.owner?.close(); } catch { /* closed */ } rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  await f.owner.close();
  const storage = readGatewayConfig(f.configFile).storage;
  return { storage, lock: join(storage, LEASE), guard: join(storage, GUARD) };
}
/** Replaces fs[method] until the test ends (or restore()), so Core's own calls (live ESM bindings) see it too. */
function hook(t, method, wrap) {
  const real = fs[method];
  fs[method] = wrap(real);
  syncBuiltinESMExports();
  const restore = () => { fs[method] = real; syncBuiltinESMExports(); };
  t.after(restore);
  return restore;
}
/**
 * Runs `act(path, look)` once, at the first look (lstat) at `name` while the file there is EMPTY: that is inside Core's
 * openNewFileAtName, between the exclusive create and its identity check. `look()` is the real lstat the check asked for.
 */
function atEmptyLook(t, name, act) {
  let fired = false;
  const restore = hook(t, "lstatSync", (real) => function (target, ...rest) {
    if (!fired && basename(String(target)) === name) {
      let seen;
      try { seen = real.call(fs, target); } catch { seen = undefined; }
      if (seen?.isFile() && seen.size === 0) { fired = true; return act(String(target), () => real.call(fs, target, ...rest)); }
    }
    return real.call(fs, target, ...rest);
  });
  return { fired: () => fired, restore };
}
/** Runs `act(path, open)` once, at the exclusive create (openSync) of `name`, before it; `open()` is the real create. */
function atCreate(t, name, act) {
  let fired = false;
  const restore = hook(t, "openSync", (real) => function (target, ...rest) {
    if (!fired && basename(String(target)) === name) { fired = true; return act(String(target), () => real.call(fs, target, ...rest)); }
    return real.call(fs, target, ...rest);
  });
  return { fired: () => fired, restore };
}
const cannotExamine = () => { throw Object.assign(new Error("EACCES: permission denied, lstat"), { code: "EACCES", syscall: "lstat" }); };
const ioError = () => { throw Object.assign(new Error("EIO: i/o error, open"), { code: "EIO", syscall: "open" }); };
/** The refusal's code and projection, or the raw error's code. */
const refusal = (error) => error?.code === "HOST_ALREADY_OWNED" ? { code: error.code, ...error.hostOwned } : { raw: error?.code ?? String(error) };

const NOT_ESTABLISHED = { code: "HOST_ALREADY_OWNED", message: ops.GUARD_MESSAGE_NOT_ESTABLISHED, nextStep: ops.GUARD_NEXT_STEP_NOT_ESTABLISHED, leftover: GUARD };
const LEFTOVER_MESSAGE = "A temporary lease file from an earlier start or stop is in this storage directory, and the process recorded in it may still be running.";
const LEFTOVER_NEXT_STEP = "Wait for that process to finish, then start again. If no gateway or operator command for this storage directory is running, delete the file named in leftover from the storage directory, then start again. --confirm-all-stopped does not override this leftover check.";

test("guard (a), control: another taker's guard (a readable record) at the name when recover-dead-host creates its own (EEXIST): the guard's leftover refusal naming it and its holder (rc.3 words); the other guard kept", async (t) => {
  const { storage, lock, guard } = await storageOf(t);
  const own = (() => { const lease = ops.acquireHostLease(storage), record = JSON.parse(readFileSync(lock, "utf8")); lease.release(); return record; })();
  const bytes = JSON.stringify({ ...own, host: "b15-other-host", nonce: "nonce-b15-guard-a" });
  const create = atCreate(t, GUARD, (name, open) => { writeFileSync(name, bytes, { mode: 0o600 }); return open(); });
  assert.throws(() => ops.recoverDeadHost(storage), (error) => {
    const r = refusal(error);
    assert.deepEqual([r.code, r.message, r.nextStep, r.leftover, r.holder?.host], ["HOST_ALREADY_OWNED", LEFTOVER_MESSAGE, LEFTOVER_NEXT_STEP, GUARD, "b15-other-host"]);
    return true;
  }, "a confirmed name conflict at the guard");
  create.restore();
  assert.equal(readFileSync(guard, "utf8"), bytes, "the other guard is kept");
});

test("guard (b): the guard's name cannot be examined right after recover-dead-host creates it (every platform, UNEXAMINED): the guard's NOT_ESTABLISHED refusal with the look's error code as a closed field; the file kept", async (t) => {
  const { storage, guard } = await storageOf(t);
  const failed = Object.assign(new Error("EACCES: permission denied, lstat"), { code: "EACCES", syscall: "lstat" });
  const look = atEmptyLook(t, GUARD, () => { throw failed; });
  assert.throws(() => ops.recoverDeadHost(storage), (error) => { assert.deepEqual(refusal(error), NOT_ESTABLISHED); assert.equal(error.inspectionCause, "EACCES", "the failed look's code travels as a closed field"); assert.equal(Object.hasOwn(error, "cause"), false, "never the error object itself (refusal-scan MR-193)"); return true; }, "ownership of the guard not established (UNEXAMINED): the fixed words, naming the guard");
  look.restore();
  assert.equal(look.fired(), true, "the check looked at the empty guard");
  assert.equal(existsSync(guard) && readFileSync(guard).length === 0, true, "the guard is not removed (no reclaim on this refusal)");
});

test("guard (c): another taker's guard put at the guard's name between a POSIX takeover's create and Core's check (MISMATCH): the guard's leftover refusal naming that holder; that file and the lease untouched", async (t) => {
  if (WIN) return t.skip("POSIX only: a Windows start takes no guard (recover-dead-host's guard is case (b))");
  const { storage, lock, guard } = await storageOf(t);
  const leaseBytes = Buffer.from("{}");
  const own = (() => { const lease = ops.acquireHostLease(storage), record = JSON.parse(readFileSync(lock, "utf8")); lease.release(); return record; })();
  writeFileSync(lock, leaseBytes, { mode: 0o600 });
  const other = join(storage, "b15-other-file");
  writeFileSync(other, JSON.stringify({ ...own, host: "b15-other-host", nonce: "nonce-b15-other-guard" }), { mode: 0o600 });
  const bytes = readFileSync(other);
  const look = atEmptyLook(t, GUARD, (name, real) => { renameSync(other, name); return real(); });
  assert.throws(() => ops.acquireHostLease(storage), (error) => {
    const r = refusal(error);
    assert.deepEqual([r.code, r.message, r.nextStep, r.leftover, r.holder?.host, r.holder?.pid], ["HOST_ALREADY_OWNED", LEFTOVER_MESSAGE, LEFTOVER_NEXT_STEP, GUARD, "b15-other-host", process.pid]);
    return true;
  }, "the start's guard, a confirmed mismatch: the leftover refusal naming the guard and its holder");
  look.restore();
  assert.equal(look.fired(), true, "the check looked at the empty guard");
  assert.deepEqual(readFileSync(guard), bytes, "the file at the guard's name is untouched");
  assert.deepEqual(readFileSync(lock), leaseBytes, "the lease is untouched: the start stopped at its guard");
});

test("guard (d), contrast: a symbolic link at the guard's name stays its own refusal (raw ELOOP naming the link's target)", async (t) => {
  const { storage, guard } = await storageOf(t);
  const target = join(storage, "b15-elsewhere.json");
  if (WIN) {
    // Windows: a link put at the name just before the create (after the leftover sweep); the create follows it (no O_NOFOLLOW)
    // and Core's check finds it. First: may this account make a symbolic link at all?
    const probe = join(storage, "b15-link-probe");
    try { symlinkSync(target, probe, "file"); unlinkSync(probe); } catch (error) { if (error?.code === "EPERM") return t.skip("this account cannot make a symbolic link"); throw error; }
    atCreate(t, GUARD, (name, open) => { symlinkSync(target, name, "file"); return open(); });
  } else {
    // POSIX: O_EXCL never follows a link, so the link is put at the name after the create, before Core's check.
    atEmptyLook(t, GUARD, (name, real) => { unlinkSync(name); symlinkSync(target, name); return real(); });
  }
  assert.throws(() => ops.recoverDeadHost(storage), (error) => error?.code === "ELOOP" && typeof error.strayTarget === "string", "a link at the guard's name: ELOOP with its target named");
  assert.equal(fs.lstatSync(guard).isSymbolicLink(), true, "the link is left as it is");
});

test("guard (e), contrast: an unrelated I/O error at the guard's create stays raw (its own code), not an ownership refusal", async (t) => {
  const { storage, guard } = await storageOf(t);
  const create = atCreate(t, GUARD, ioError);
  assert.throws(() => ops.recoverDeadHost(storage), (error) => error?.code === "EIO", "the I/O error is passed on as it is");
  create.restore();
  assert.equal(create.fired(), true, "the guard's create was reached");
  assert.equal(existsSync(guard), false, "nothing was created");
});

// Design-03 section 4: a leftover whose record cannot be read gets W13, not the rc.3 leftover words ("the process recorded in it
// may still be running"). RED until design-03 section 4's words land.
const W13 = {"message":"A temporary lease file from an earlier start or stop is in this storage directory, and it cannot be read.","nextStep":"Nothing was removed. If no gateway or operator command for this storage directory is running, delete the file named in leftover from the storage directory, then start again. --confirm-all-stopped does not override this leftover check."};
test("guard (f): a confirmed mismatch at the guard on every platform (the look finds another file's identity; MISMATCH): the guard's leftover refusal from the record at the name (here the empty guard: W13, no holder)", async (t) => {
  const { storage, guard } = await storageOf(t);
  const other = join(storage, "b15-other-file");
  writeFileSync(other, "{}", { mode: 0o600 });
  const realLstat = fs.lstatSync;
  const look = atEmptyLook(t, GUARD, () => realLstat.call(fs, other, { bigint: true }));
  assert.throws(() => ops.recoverDeadHost(storage), (error) => assert.deepEqual(refusal(error), { code: "HOST_ALREADY_OWNED", ...W13, leftover: GUARD }) ?? true, "MISMATCH: the leftover refusal with W13, not NOT_ESTABLISHED");
  look.restore();
  assert.equal(look.fired(), true, "the check looked at the empty guard");
  assert.equal(existsSync(guard), true, "the guard is not removed");
});

test("guard (g), Astra round 2: an OLD untagged ELOOP at the guard's create (no nameState, no strayTarget) is read as UNEXAMINED: the guard's NOT_ESTABLISHED refusal", async (t) => {
  const { storage } = await storageOf(t);
  const create = atCreate(t, GUARD, () => { throw Object.assign(new Error("ELOOP: not the new file; nothing was written"), { code: "ELOOP" }); });
  assert.throws(() => ops.recoverDeadHost(storage), (error) => assert.deepEqual(refusal(error), NOT_ESTABLISHED) ?? true, "an untagged ELOOP at the guard: the conservative refusal");
  create.restore();
  assert.equal(create.fired(), true, "the guard's create was reached");
});

test("guard (h), Astra round 2: a link at the guard's name whose target cannot be read (LINK, no strayTarget) stays the raw link refusal", async (t) => {
  if (WIN) return t.skip("POSIX only: the link is put at the name after the create; on Windows the new guard is held open there");
  const { storage, guard } = await storageOf(t);
  atEmptyLook(t, GUARD, (name, real) => { unlinkSync(name); symlinkSync(join(storage, "b15-elsewhere.json"), name); return real(); });
  let read = false;
  hook(t, "readlinkSync", (real) => function (target, ...rest) { if (!read && basename(String(target)) === GUARD) { read = true; throw Object.assign(new Error("EACCES: permission denied, readlink"), { code: "EACCES" }); } return real.call(fs, target, ...rest); });
  assert.throws(() => ops.recoverDeadHost(storage), (error) => error?.code === "ELOOP" && error.nameState === "LINK" && error.strayTarget === undefined && /is a symbolic link/.test(error.message), "the link refusal, without a target");
  assert.equal(fs.lstatSync(guard).isSymbolicLink(), true, "the link is left as it is");
});

test("guard (i), design-03 T21: the system's own ELOOP on the guard's open (untagged, syscall \"open\") stays raw", async (t) => {
  const { storage } = await storageOf(t);
  const fromOpen = Object.assign(new Error("ELOOP: too many symbolic links encountered, open"), { code: "ELOOP", syscall: "open", errno: -62 });
  const create = atCreate(t, GUARD, () => { throw fromOpen; });
  assert.throws(() => ops.recoverDeadHost(storage), (error) => error === fromOpen, "the open's own error, unchanged");
  create.restore();
});
