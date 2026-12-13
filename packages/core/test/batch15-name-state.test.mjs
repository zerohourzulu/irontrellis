// Batch 15 (the Coordinator's decision on helper E2's proposal, PORT-RESULT-ADDENDUM-01.md; Astra 20261211T210100Z point 5):
// Core's "not the new file" refusal (ELOOP, MR-483) says WHICH case it is, so a caller can tell an identified name mismatch from a
// failure to examine the name. `nameState` on the ELOOP of openNewFileAtName and openNewLockFileAtName:
//   "LINK"       a symbolic link is at the name (strayTarget names its target, as before)
//   "MISMATCH"   the name was examined and holds something other than the new file (no strayTarget, no cause)
//   "UNEXAMINED" the look at the name failed; that look's own error is kept as `cause` (no strayTarget)
// Red at 11e60a49 (no nameState, no cause). The moment is reproduced in-process: the look (lstat) of the name is wrapped
// (fs wrapped, syncBuiltinESMExports), as lock-create-race.test.mjs does.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs, { mkdtempSync, realpathSync, renameSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";

const platform = await import("../src/platform.ts");
const WIN = process.platform === "win32";
const workspace = (t) => {
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-b15-name-state-"))));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  return dir;
};
/** Replaces the FIRST look (lstat) at `path` with `act(look)`, where look() is the real lstat that was asked for. */
function atFirstLook(t, path, act) {
  const real = fs.lstatSync;
  let fired = false;
  fs.lstatSync = function (p, ...rest) {
    if (!fired && String(p) === path) { fired = true; return act(() => real.call(fs, p, ...rest), rest); }
    return real.call(fs, p, ...rest);
  };
  syncBuiltinESMExports();
  const restore = () => { if (fs.lstatSync !== real) { fs.lstatSync = real; syncBuiltinESMExports(); } };
  t.after(restore);
  return { fired: () => fired, restore };
}
/** A link is made here only when this account may make one (Windows without the privilege may not). */
function canLink(dir) {
  try { symlinkSync(join(dir, "missing"), join(dir, "link-probe"), "file"); unlinkSync(join(dir, "link-probe")); return true; }
  catch (error) { if (error?.code === "EPERM") return false; throw error; }
}
const refusal = (fn) => { try { fn(); } catch (error) { return error; } assert.fail("the create was not refused"); };
const shape = (error) => ({ code: error?.code, nameState: error?.nameState, stray: typeof error?.strayTarget === "string", cause: error?.cause === undefined ? undefined : error.cause.code });

test("nameState LINK: a symbolic link at the new file's name (openNewFileAtName): ELOOP, strayTarget, no cause", async (t) => {
  const dir = workspace(t), name = join(dir, "new.json"), target = join(dir, "elsewhere.json");
  if (WIN) {
    if (!canLink(dir)) return t.skip("this account cannot make a symbolic link");
    symlinkSync(target, name, "file"); // Windows: the create follows it (no O_NOFOLLOW); the look finds the link
  } else {
    atFirstLook(t, name, (look) => { unlinkSync(name); symlinkSync(target, name); return look(); }); // POSIX: O_EXCL never follows one
  }
  assert.deepEqual(shape(refusal(() => platform.openNewFileAtName(name, 0o600))), { code: "ELOOP", nameState: "LINK", stray: true, cause: undefined });
});

test("nameState MISMATCH: another file put at the name between the create and the look (POSIX, a real rename): no strayTarget, no cause", async (t) => {
  if (WIN) return t.skip("POSIX only: on Windows the new file is open, so it cannot be replaced; the stand-in case covers Windows");
  const dir = workspace(t), name = join(dir, "new.json"), other = join(dir, "other.json");
  writeFileSync(other, "{}");
  atFirstLook(t, name, (look) => { renameSync(other, name); return look(); });
  assert.deepEqual(shape(refusal(() => platform.openNewFileAtName(name, 0o600, "wx+"))), { code: "ELOOP", nameState: "MISMATCH", stray: false, cause: undefined });
});

test("nameState MISMATCH (every platform): the look finds another file's identity at the name", async (t) => {
  const dir = workspace(t), name = join(dir, "new.json"), other = join(dir, "other.json");
  writeFileSync(other, "{}");
  const real = fs.lstatSync;
  atFirstLook(t, name, (look, rest) => real.call(fs, other, ...rest));
  assert.deepEqual(shape(refusal(() => platform.openNewFileAtName(name, 0o600))), { code: "ELOOP", nameState: "MISMATCH", stray: false, cause: undefined });
});

test("nameState UNEXAMINED: the look at the name fails; that look's own error is kept as cause (openNewFileAtName)", async (t) => {
  const dir = workspace(t), name = join(dir, "new.json");
  const failed = Object.assign(new Error("EACCES: permission denied, lstat"), { code: "EACCES", syscall: "lstat" });
  atFirstLook(t, name, () => { throw failed; });
  const error = refusal(() => platform.openNewFileAtName(name, 0o600, "wx"));
  assert.deepEqual(shape(error), { code: "ELOOP", nameState: "UNEXAMINED", stray: false, cause: "EACCES" });
  assert.equal(error.cause, failed, "the very error the look threw");
});

test("nameState UNEXAMINED on the lock create (openNewLockFileAtName): a look that fails other than ENOENT keeps its error as cause", async (t) => {
  const dir = workspace(t), name = join(dir, "store.lock");
  const failed = Object.assign(new Error("EACCES: permission denied, lstat"), { code: "EACCES", syscall: "lstat" });
  atFirstLook(t, name, () => { throw failed; });
  const error = refusal(() => platform.openNewLockFileAtName(name, 0o600));
  assert.deepEqual(shape(error), { code: "ELOOP", nameState: "UNEXAMINED", stray: false, cause: "EACCES" });
  assert.equal(error.cause, failed, "the very error the look threw");
});

test("nameState LINK on the lock create (openNewLockFileAtName, POSIX): a link at the lock's name", async (t) => {
  if (WIN) return t.skip("POSIX only: the lock is created \"wx\"; on Windows a planted link is the MR-483 lock tests' case");
  const dir = workspace(t), name = join(dir, "store.lock"), target = join(dir, "elsewhere.lock");
  atFirstLook(t, name, (look) => { unlinkSync(name); symlinkSync(target, name); return look(); });
  assert.deepEqual(shape(refusal(() => platform.openNewLockFileAtName(name, 0o600))), { code: "ELOOP", nameState: "LINK", stray: true, cause: undefined });
});
