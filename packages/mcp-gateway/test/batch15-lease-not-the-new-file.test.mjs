// Batch 15, the host lease's create (EMPTY-LEASE-DESIGN.md section 1, case E11; Astra 20261211T210100Z point 5): Core's
// openNewFileAtName checks, after the exclusive create and before a byte is written, that the name (examined without following)
// holds the file it created. When it does not, it throws ELOOP with nameState (4c3ea390): "LINK" (strayTarget), "MISMATCH" (the
// name examined, another file there) or "UNEXAMINED" (the look failed; its error is cause). The lease's create sites:
//   MISMATCH: a confirmed name conflict, refused as EEXIST is (HOST_ALREADY_OWNED from the record at the name, naming its holder
//     when it can be read)
//   UNEXAMINED: HOST_ALREADY_OWNED with the fixed NOT_ESTABLISHED words (no holder claimed; nothing written; nothing removed),
//     the look's own error kept as the refusal's cause
//   LINK, and any other error: raw, as Core or the system gave them
// History: at 962cea21 (i)-(iii) ended in the raw ELOOP; at 1ed0eb2a all three in the record-based refusal; at d741705d all three in
// NOT_ESTABLISHED; now (i) and (iii) (a confirmed mismatch) name the holder, (ii) keeps NOT_ESTABLISHED and its cause.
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
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "lease-b15-")))), f = await setup(join(root, "case"));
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

/** A lease record of another host's holder, as this process would write it (its place, account and start time). */
function otherHolderBytes(storage, lock) {
  const lease = ops.acquireHostLease(storage), own = JSON.parse(readFileSync(lock, "utf8"));
  lease.release();
  return JSON.stringify({ ...own, host: "b15-other-host", nonce: "nonce-b15-other" });
}
/** A confirmed name conflict: the refusal reads the record at the name and names its holder (another host's). */
const namesOtherHolder = (error) => {
  const r = refusal(error);
  assert.deepEqual([r.code, r.message, r.nextStep, r.holder?.host, r.holder?.pid], ["HOST_ALREADY_OWNED", ops.HOST_OWNED_MESSAGE, ops.HOST_OWNED_NEXT_STEP_OTHER_HOST, "b15-other-host", process.pid]);
  return true;
};
const NOT_ESTABLISHED = { code: "HOST_ALREADY_OWNED", message: ops.HOST_OWNED_MESSAGE_NOT_ESTABLISHED, nextStep: ops.HOST_OWNED_NEXT_STEP_NOT_ESTABLISHED };

test("E11 (i): another holder's lease put at the name between its create and Core's check (POSIX create, MISMATCH): HOST_ALREADY_OWNED naming that holder, and its file untouched", async (t) => {
  if (WIN) return t.skip("POSIX only: on Windows the lease is created open; case (vi) covers a mismatch there");
  const { storage, lock } = await storageOf(t);
  const other = join(storage, "b15-other-file");
  writeFileSync(other, otherHolderBytes(storage, lock), { mode: 0o600 });
  const bytes = readFileSync(other);
  const look = atEmptyLook(t, LEASE, (name, real) => { renameSync(other, name); return real(); });
  assert.throws(() => ops.acquireHostLease(storage), namesOtherHolder, "a confirmed mismatch: refused as a name conflict, naming the holder");
  look.restore();
  assert.equal(look.fired(), true, "the check looked at the empty lease");
  assert.deepEqual(readFileSync(lock), bytes, "the file put at the name is untouched: nothing was written, nothing removed");
});

test("E11 (ii): the lease's name cannot be examined right after its create (every platform, UNEXAMINED): the NOT_ESTABLISHED refusal with the look's error code as a closed field, the created file kept", async (t) => {
  const { storage, lock } = await storageOf(t);
  const failed = Object.assign(new Error("EACCES: permission denied, lstat"), { code: "EACCES", syscall: "lstat" });
  const look = atEmptyLook(t, LEASE, () => { throw failed; });
  assert.throws(() => ops.acquireHostLease(storage), (error) => { assert.deepEqual(refusal(error), NOT_ESTABLISHED); assert.equal(error.inspectionCause, "EACCES", "the failed look's code travels as a closed field"); assert.equal(Object.hasOwn(error, "cause"), false, "never the error object itself (refusal-scan MR-193)"); return true; }, "a name that cannot be examined (UNEXAMINED): the fixed words, the closed cause code kept");
  look.restore();
  assert.equal(look.fired(), true, "the check looked at the empty lease");
  assert.equal(existsSync(lock) && readFileSync(lock).length === 0, true, "the empty file this start created is not removed (no reclaim on this refusal)");
});

test("E11 (iii): the takeover's new lease replaced by another holder's between its create and Core's check (POSIX takeover, MISMATCH): HOST_ALREADY_OWNED naming that holder", async (t) => {
  if (WIN) return t.skip("POSIX only: a Windows takeover renames a written lease into place, with no create at the lease's name");
  const { storage, lock } = await storageOf(t);
  const own = (() => { const lease = ops.acquireHostLease(storage), record = JSON.parse(readFileSync(lock, "utf8")); lease.release(); return record; })();
  writeFileSync(lock, JSON.stringify({ ...own, pid: spawnSync(process.execPath, ["-e", "0"]).pid, nonce: "nonce-b15-ended" }), { mode: 0o600 });
  const other = join(storage, "b15-other-file");
  writeFileSync(other, JSON.stringify({ ...own, host: "b15-other-host", nonce: "nonce-b15-other" }), { mode: 0o600 });
  const bytes = readFileSync(other);
  const look = atEmptyLook(t, LEASE, (name, real) => { renameSync(other, name); return real(); });
  assert.throws(() => ops.acquireHostLease(storage), namesOtherHolder, "the takeover's create, a confirmed mismatch: refused naming the holder");
  look.restore();
  assert.equal(look.fired(), true, "the ended lease was set aside and the new one created");
  assert.deepEqual(readFileSync(lock), bytes, "the file put at the name is untouched");
});

test("E11 (iv), contrast: a symbolic link at the lease's name stays its own refusal (raw ELOOP naming the link's target)", async (t) => {
  const { storage, lock } = await storageOf(t);
  const target = join(storage, "b15-elsewhere.json");
  if (WIN) {
    // Windows: the create follows a link at the name to a missing file (no O_NOFOLLOW); Core's check finds the link.
    try { symlinkSync(target, lock, "file"); } catch (error) { if (error?.code === "EPERM") return t.skip("this account cannot make a symbolic link"); throw error; }
  } else {
    // POSIX: O_EXCL never follows a link, so the link is put at the name after the create, before Core's check.
    atEmptyLook(t, LEASE, (name, real) => { unlinkSync(name); symlinkSync(target, name); return real(); });
  }
  assert.throws(() => ops.acquireHostLease(storage), (error) => error?.code === "ELOOP" && typeof error.strayTarget === "string", "a link at the name: ELOOP with its target named");
  assert.equal(fs.lstatSync(lock).isSymbolicLink(), true, "the link is left as it is");
});

test("E11 (v), contrast: an unrelated I/O error at the lease's create stays raw (its own code), not an ownership refusal", async (t) => {
  const { storage, lock } = await storageOf(t);
  const create = atCreate(t, LEASE, ioError);
  assert.throws(() => ops.acquireHostLease(storage), (error) => error?.code === "EIO", "the I/O error is passed on as it is");
  create.restore();
  assert.equal(create.fired(), true, "the lease's create was reached");
  assert.equal(existsSync(lock), false, "nothing was created");
});

// Design-03 section 4: a MISMATCH names no holder by itself; the words come from the class of what is at the name. Here that is
// this start's own EMPTY file (class C): W1. RED until design-03 section 4's classes land (today: the UNVERIFIABLE words).
const W1 = {"message":"This storage directory's lease file, gateway-host.lock.json, is empty. A gateway that is starting leaves it empty for a moment; this start cannot tell whether one is.","nextStep":"Nothing was removed. Wait a few seconds and start again. If it is still refused, stop every gateway and operator command for this storage directory, run `irontrellis-mcp-ops recover-dead-host --storage <configured-storage-directory> --confirm-all-stopped`, then start again."};
test("E11 (vi): a confirmed mismatch on every platform (the look finds another file's identity at the name; MISMATCH): refused from the class of what is at the name (here the empty lease: W1, no holder)", async (t) => {
  const { storage } = await storageOf(t);
  const other = join(storage, "b15-other-file");
  writeFileSync(other, "{}", { mode: 0o600 });
  const realLstat = fs.lstatSync;
  const look = atEmptyLook(t, LEASE, () => realLstat.call(fs, other, { bigint: true }));
  assert.throws(() => ops.acquireHostLease(storage), (error) => assert.deepEqual(refusal(error), { code: "HOST_ALREADY_OWNED", ...W1 }) ?? true, "MISMATCH: the class words (W1), not NOT_ESTABLISHED, no holder");
  look.restore();
  assert.equal(look.fired(), true, "the check looked at the empty lease");
});

test("E11 (vii), Astra round 2: a link at the lease's name whose target cannot be read (LINK, no strayTarget) keeps the link-specific refusal (raw ELOOP saying it is a symbolic link), not NOT_ESTABLISHED and not a holder", async (t) => {
  if (WIN) return t.skip("POSIX only: the link is put at the name after the create; on Windows the new lease is held open there");
  const { storage, lock } = await storageOf(t);
  atEmptyLook(t, LEASE, (name, real) => { unlinkSync(name); symlinkSync(join(storage, "b15-elsewhere.json"), name); return real(); });
  let read = false;
  hook(t, "readlinkSync", (real) => function (target, ...rest) { if (!read && basename(String(target)) === LEASE) { read = true; throw Object.assign(new Error("EACCES: permission denied, readlink"), { code: "EACCES" }); } return real.call(fs, target, ...rest); });
  assert.throws(() => ops.acquireHostLease(storage), (error) => error?.code === "ELOOP" && error.nameState === "LINK" && error.strayTarget === undefined && /is a symbolic link/.test(error.message), "the link refusal, without a target");
  assert.equal(fs.lstatSync(lock).isSymbolicLink(), true, "the link is left as it is");
});

test("E11 (viii), Astra round 2: an OLD untagged ELOOP (no nameState, no strayTarget; an older Core) is read as UNEXAMINED: the NOT_ESTABLISHED refusal, no holder claimed", async (t) => {
  const { storage } = await storageOf(t);
  const create = atCreate(t, LEASE, () => { throw Object.assign(new Error("ELOOP: not the new file; nothing was written"), { code: "ELOOP" }); });
  assert.throws(() => ops.acquireHostLease(storage), (error) => assert.deepEqual(refusal(error), NOT_ESTABLISHED) ?? true, "an untagged ELOOP: the conservative refusal");
  create.restore();
  assert.equal(create.fired(), true, "the lease's create was reached");
});

test("E11 (ix), design-03 T21: the system's own ELOOP on the open (untagged, syscall \"open\") stays raw; an older Core's untagged ELOOP WITH strayTarget is the link refusal (raw)", async (t) => {
  const { storage } = await storageOf(t);
  const fromOpen = Object.assign(new Error("ELOOP: too many symbolic links encountered, open"), { code: "ELOOP", syscall: "open", errno: -62 });
  let create = atCreate(t, LEASE, () => { throw fromOpen; });
  assert.throws(() => ops.acquireHostLease(storage), (error) => error === fromOpen, "the open's own error, unchanged");
  create.restore();
  create = atCreate(t, LEASE, () => { throw Object.assign(new Error("ELOOP: a symbolic link"), { code: "ELOOP", strayTarget: join(storage, "b15-elsewhere") }); });
  assert.throws(() => ops.acquireHostLease(storage), (error) => error?.code === "ELOOP" && typeof error.strayTarget === "string" && error.hostOwned === undefined, "an older Core's link refusal, unchanged");
  create.restore();
});
