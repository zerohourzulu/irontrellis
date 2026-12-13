// Batch 15, Astra round 2 (20261211T220125Z point 1): nameState classifies the DECISIVE observation itself and keeps that
// observation's own error. At 4c3ea390 a second look decided the state: a link seen by the first look became MISMATCH when its
// target could not be read, or when the name changed before the second look; an inspection failure became LINK when a link was at
// the name by the second look. Now:
//   the first look saw a link           -> "LINK"; strayTarget only when the target can be read (optional), never MISMATCH
//   the look (or the descriptor's fstat) threw -> "UNEXAMINED", cause = that error, causeCode = its code (a closed token)
//   the look saw anything else           -> "MISMATCH"
// for both exclusive-create helpers (openNewFileAtName, openNewLockFileAtName).
// Design-03 (EMPTY-LEASE-DESIGN-03.md section 1, sha256 7252f5a2…ccd7) adds: a LINK whose readlink fails keeps that error as
// targetError, and its message is "<path> is a symbolic link (its target could not be read); nothing was written"; a MISMATCH keeps
// what the look saw as observed { dev, ino, kind } (diagnosis only); a failed look is UNEXAMINED whatever its errno, ENOENT included. POSIX only for the cases that put a link at the
// name after the create (Windows holds the new file open there); the Windows link case is batch15-name-state.test.mjs.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs, { mkdtempSync, realpathSync, rmSync, symlinkSync, unlinkSync, writeFileSync, renameSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";

const platform = await import("../src/platform.ts");
const WIN = process.platform === "win32";
const POSIX_ONLY = "POSIX only: a link is put at the name after the create; on Windows the new file is held open there";
const workspace = (t) => {
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-b15-decisive-"))));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  return dir;
};
/** Wraps fs[method] for calls naming `path`: the n-th such call runs steps[n](real) instead (until the steps run out). */
function onCalls(t, method, path, steps) {
  const real = fs[method];
  let calls = 0;
  fs[method] = function (p, ...rest) {
    if (String(p) === path && calls < steps.length) return steps[calls++](() => real.call(fs, p, ...rest));
    return real.call(fs, p, ...rest);
  };
  syncBuiltinESMExports();
  t.after(() => { fs[method] = real; syncBuiltinESMExports(); });
}
const refusal = (fn) => { try { fn(); } catch (error) { return error; } assert.fail("the create was not refused"); };
const shape = (error) => ({ code: error?.code, nameState: error?.nameState, stray: typeof error?.strayTarget === "string", causeCode: error?.causeCode });
const accessDenied = () => Object.assign(new Error("EACCES: permission denied"), { code: "EACCES" });
const HELPERS = [["openNewFileAtName", (p) => platform.openNewFileAtName(p, 0o600)], ["openNewLockFileAtName", (p) => platform.openNewLockFileAtName(p, 0o600)]];

for (const [helper, create] of HELPERS) {
  test(helper + ": a link whose target cannot be read stays LINK (no strayTarget), never MISMATCH; the refusal still says it is a symbolic link", async (t) => {
    if (WIN) return t.skip(POSIX_ONLY);
    const dir = workspace(t), name = join(dir, "new.lock"), target = join(dir, "elsewhere");
    onCalls(t, "lstatSync", name, [(look) => { unlinkSync(name); symlinkSync(target, name); return look(); }]);
    onCalls(t, "readlinkSync", name, [() => { throw accessDenied(); }]);
    const error = refusal(() => create(name));
    assert.deepEqual(shape(error), { code: "ELOOP", nameState: "LINK", stray: false, causeCode: undefined });
    assert.equal(error.message, "ELOOP: " + name + " is a symbolic link (its target could not be read); nothing was written", "design-03's words for a link without a target");
    assert.equal(error.targetError?.code, "EACCES", "the failed readlink's own error is kept as targetError");
  });

  test(helper + ": a link seen by the decisive look stays LINK when the name changes afterwards (no second look decides)", async (t) => {
    if (WIN) return t.skip(POSIX_ONLY);
    const dir = workspace(t), name = join(dir, "new.lock"), target = join(dir, "elsewhere"), other = join(dir, "other");
    writeFileSync(other, "x");
    // The first look sees the link; right after it a regular file replaces the link (any later look would see a file).
    onCalls(t, "lstatSync", name, [(look) => { unlinkSync(name); symlinkSync(target, name); const seen = look(); renameSync(other, name); return seen; }]);
    const error = refusal(() => create(name));
    assert.deepEqual(shape(error), { code: "ELOOP", nameState: "LINK", stray: false, causeCode: undefined });
    assert.equal(error.targetError?.code, "EINVAL", "readlink of what is now a regular file fails: kept as targetError");
  });

  test(helper + ": an inspection failure stays UNEXAMINED with its own error, even when a link is at the name afterwards", async (t) => {
    if (WIN) return t.skip(POSIX_ONLY);
    const dir = workspace(t), name = join(dir, "new.lock"), target = join(dir, "elsewhere"), failed = accessDenied();
    onCalls(t, "lstatSync", name, [() => { unlinkSync(name); symlinkSync(target, name); throw failed; }]);
    const error = refusal(() => create(name));
    assert.deepEqual(shape(error), { code: "ELOOP", nameState: "UNEXAMINED", stray: false, causeCode: "EACCES" });
    assert.equal(error.cause, failed, "the decisive look's own error");
  });

  test(helper + ": an inspection failure stays UNEXAMINED (never MISMATCH) when another file is at the name afterwards", async (t) => {
    if (WIN) return t.skip(POSIX_ONLY);
    const dir = workspace(t), name = join(dir, "new.lock"), other = join(dir, "other"), failed = accessDenied();
    writeFileSync(other, "x");
    onCalls(t, "lstatSync", name, [() => { renameSync(other, name); throw failed; }]);
    const error = refusal(() => create(name));
    assert.deepEqual(shape(error), { code: "ELOOP", nameState: "UNEXAMINED", stray: false, causeCode: "EACCES" });
    assert.equal(error.cause, failed, "the decisive look's own error");
  });

  test(helper + ": a failed fstat of the new descriptor is UNEXAMINED with its own error and closed code (every platform)", async (t) => {
    const dir = workspace(t), name = join(dir, "new.lock"), failed = Object.assign(new Error("EIO: i/o error, fstat"), { code: "EIO" });
    const real = fs.fstatSync;
    let fired = false;
    fs.fstatSync = function (fd, ...rest) { if (!fired) { fired = true; throw failed; } return real.call(fs, fd, ...rest); };
    syncBuiltinESMExports();
    t.after(() => { fs.fstatSync = real; syncBuiltinESMExports(); });
    const error = refusal(() => create(name));
    fs.fstatSync = real; syncBuiltinESMExports();
    assert.deepEqual(shape(error), { code: "ELOOP", nameState: "UNEXAMINED", stray: false, causeCode: "EIO" });
    assert.equal(error.cause, failed, "the fstat's own error");
  });
}

for (const [helper, create] of HELPERS) {
  test(helper + (helper === "openNewLockFileAtName" ? " (design-03, control): the lock create has no MISMATCH: anything at the name other than the new file or a link is contention (EEXIST, unchanged)" : " (design-03): a MISMATCH keeps what the decisive look saw as observed { dev, ino, kind }, for diagnosis"), async (t) => {
    const dir = workspace(t), name = join(dir, "new.lock"), other = join(dir, "other");
    writeFileSync(other, "x");
    const seenOther = fs.lstatSync(other, { bigint: true });
    if (helper === "openNewLockFileAtName") {
      const folder = join(dir, "folder"); fs.mkdirSync(folder);
      onCalls(t, "lstatSync", name, [() => fs.lstatSync(folder, { bigint: true })]);
      assert.equal(refusal(() => create(name)).code, "EEXIST", "a folder at the lock's name is contention, as another file is");
      return;
    }
    onCalls(t, "lstatSync", name, [() => fs.lstatSync(other, { bigint: true })]);
    const error = refusal(() => create(name));
    assert.deepEqual(shape(error), { code: "ELOOP", nameState: "MISMATCH", stray: false, causeCode: undefined });
    assert.deepEqual(error.observed, { dev: seenOther.dev, ino: seenOther.ino, kind: "file" }, "what the look saw");
  });

  test(helper + " (design-03): a look that fails with ENOENT is UNEXAMINED with its error (openNewFileAtName); the lock create keeps retrying ENOENT and reads it as contention", async (t) => {
    const dir = workspace(t), name = join(dir, "new.lock");
    const gone = Object.assign(new Error("ENOENT: no such file or directory, lstat"), { code: "ENOENT" });
    if (helper === "openNewLockFileAtName") {
      onCalls(t, "lstatSync", name, Array.from({ length: 400 }, () => () => { throw gone; }));
      assert.equal(refusal(() => create(name)).code, "EEXIST", "the lock create: nothing at the name for LOCK_SETTLE_MS is contention (unchanged)");
      return;
    }
    onCalls(t, "lstatSync", name, [() => { throw gone; }]);
    const error = refusal(() => create(name));
    assert.deepEqual(shape(error), { code: "ELOOP", nameState: "UNEXAMINED", stray: false, causeCode: "ENOENT" });
    assert.equal(error.cause, gone, "never MISMATCH: nothing was seen at the name");
  });
}
