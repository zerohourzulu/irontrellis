// The pre106 lock race in the hook's lock files (withLockFile): as in the core's writer lock, a copy that reclaims a stale lock
// moves the name aside and links a live lock back. Before, the create's MR-483 check threw ENOENT (moved aside) or refused
// "a link is there" (another copy's lock there, no link at all). Now: moved aside and put back is this copy's lock; another
// copy's lock there is contention (held, or a wait); only a real link is called a link.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import fs, { existsSync, linkSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { hostname, tmpdir } from "node:os";
import { join } from "node:path";
const { tracked } = await import("./support/tmp.mjs");
const paths = await import("../dist/paths.js");

const workspace = (t) => {
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-hook-lock-create-"))));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  return dir;
};
function onLstat(t, path, steps) {
  const real = fs.lstatSync;
  let calls = 0;
  fs.lstatSync = function (p, ...rest) { if (String(p) === path && calls < steps.length) steps[calls++](); return real.call(this, p, ...rest); };
  syncBuiltinESMExports();
  const restore = () => { if (fs.lstatSync !== real) { fs.lstatSync = real; syncBuiltinESMExports(); } };
  t.after(restore);
  return { restore, calls: () => calls };
}
const LINK_SKIP = (() => {
  const dir = mkdtempSync(join(tmpdir(), "irontrellis-link-probe-"));
  try { symlinkSync(join(dir, "t"), join(dir, "l")); return false; } catch (error) { return `this account cannot create a symbolic link here (${error.code})`; }
  finally { rmSync(dir, { recursive: true, force: true }); }
})();

test("withLockFile: a lock moved aside for a moment by a reclaiming copy and linked back is this copy's: run() runs (was ENOENT)", async (t) => {
  const lock = join(workspace(t), "admit.lock"), aside = `${lock}.stale.mover`;
  const watch = onLstat(t, lock, [() => renameSync(lock, aside), () => { linkSync(aside, lock); unlinkSync(aside); }]);
  const out = await paths.withLockFile(lock, () => { watch.restore(); return JSON.parse(readFileSync(lock, "utf8")).pid; }, { waitMs: 0, held: () => "held" });
  assert.equal(out, process.pid, "run() ran holding this copy's lock");
  assert.equal(existsSync(lock), false, "removed at the end");
});

test("withLockFile: another copy's live lock at the name right after the create is contention: held() (waitMs 0), never a link refusal; that lock stays", async (t) => {
  const lock = join(workspace(t), "admit.lock"), aside = `${lock}.stale.mover`;
  const theirs = `${JSON.stringify({ pid: process.ppid, nonce: "0123456789abcdef", hostname: hostname() })}\n`;
  const watch = onLstat(t, lock, [() => { renameSync(lock, aside); writeFileSync(lock, theirs, { mode: 0o600 }); unlinkSync(aside); }]);
  let ran = false;
  const out = await paths.withLockFile(lock, () => { ran = true; }, { waitMs: 0, held: () => "held" });
  watch.restore();
  assert.equal(ran, false);
  assert.equal(out, "held", "the other copy holds it");
  assert.equal(readFileSync(lock, "utf8"), theirs, "the other copy's lock is untouched");
});

test("control: a symbolic link put at the lock's name is still refused, called a link and naming its target", { skip: LINK_SKIP }, async (t) => {
  const dir = workspace(t), lock = join(dir, "admit.lock"), aside = `${lock}.stale.mover`, target = join(dir, "elsewhere");
  const watch = onLstat(t, lock, [() => { renameSync(lock, aside); symlinkSync(target, lock); unlinkSync(aside); }]);
  await assert.rejects(paths.withLockFile(lock, () => {}, { waitMs: 0, held: () => "held" }), (e) => e instanceof paths.PrivateFileError && /\(a link is there\)/.test(e.message) && e.message.includes(target));
  watch.restore();
  assert.equal(existsSync(target), false, "nothing was created through the link");
});

test("openNewFileAtName (a one-shot create): another file at the name is refused as another file, never called a link, and names no target", (t) => {
  const path = join(workspace(t), "x.tmp"), aside = `${path}.aside`;
  const watch = onLstat(t, path, [() => { renameSync(path, aside); writeFileSync(path, "other"); unlinkSync(aside); }]);
  let caught;
  try { paths.openNewFileAtName(path); } catch (error) { caught = error; }
  watch.restore();
  assert.ok(caught instanceof paths.PrivateFileError, String(caught?.message));
  assert.match(caught.message, /another file is there/);
  assert.doesNotMatch(caught.message, /a link is there|Windows may have created/);
});
