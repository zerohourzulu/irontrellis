// The pre106 lock race (8 Dec 2026; the Coordinator's reading, confirmed by trace): a LOCK is created at a fixed name while a
// reclaimer of a stale lock moves that name aside for a moment (rename, compare, link a live lock back), or removes a lock it
// judged stale. Before, the create's identity check (MR-483) found nothing, or another file, at the name and refused it as
// ELOOP: the store reported READ_UNAVAILABLE and the witness state WITNESS_UNREADABLE, for a plain race. Now:
//  - moved aside and put back: the lock is this process's, and it gets in;
//  - another file at the name (another process's lock): contention, STORE_BUSY naming that holder, never READ_UNAVAILABLE;
//  - a symbolic link at the name: still refused (MR-483), naming its target; and a plain race never names a target.
// The moment is reproduced in-process: lstat of the lock path runs the mover's step first (fs wrapped, syncBuiltinESMExports).
import { test } from "node:test";
import assert from "node:assert/strict";
import fs, { existsSync, linkSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { hostname, tmpdir } from "node:os";
import { join } from "node:path";
import { performance } from "node:perf_hooks";
import { tracked } from "./support/tmp.mjs";

const { createLocalOwner, createLocalDomain } = await import("../src/owner.ts");
const { openHistoryStore, LOCK_PID_NAMESPACE } = await import("../src/store.ts");
const { updateWitnessState, witnessStatePathFor } = await import("../src/witness-state.ts");
const platform = await import("../src/platform.ts");

const workspace = (t) => {
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-lock-create-"))));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  return dir;
};
/** Runs steps[n] just before the n-th lstat of `path` (the mover acting in the create's window), then lstat as usual. */
function onLstat(t, path, steps) {
  const real = fs.lstatSync;
  let calls = 0;
  fs.lstatSync = function (p, ...rest) { if (String(p) === path && calls < steps.length) steps[calls++](); return real.call(this, p, ...rest); };
  syncBuiltinESMExports();
  const restore = () => { if (fs.lstatSync !== real) { fs.lstatSync = real; syncBuiltinESMExports(); } };
  t.after(restore);
  return { restore, calls: () => calls };
}
/** A link is made here only when this account may make one (Windows without the privilege may not). */
const LINK_SKIP = (() => {
  const dir = mkdtempSync(join(tmpdir(), "irontrellis-link-probe-"));
  try { symlinkSync(join(dir, "t"), join(dir, "l")); return false; } catch (error) { return `this account cannot create a symbolic link here (${error.code})`; }
  finally { rmSync(dir, { recursive: true, force: true }); }
})();
async function history(t) {
  const dir = workspace(t), historyFile = join(dir, "history.jsonl");
  const owner = await createLocalOwner({ historyFile, domain: createLocalDomain(), owner: "o", controller: "c", now: () => Date.now(), nextKey: false });
  await owner.close();
  const store = openHistoryStore(historyFile, { inspect: true, allowUnpinned: true });
  t.after(() => store.close());
  return { dir, store, lock: `${historyFile}.writer-lock` };
}
const moveAside = (lock, aside) => () => renameSync(lock, aside);
const putBack = (lock, aside) => () => { linkSync(aside, lock); unlinkSync(aside); };

test("a writer lock that a reclaimer moves aside for a moment and links back is this writer's: it gets in (was READ_UNAVAILABLE, ELOOP)", async (t) => {
  const { store, lock } = await history(t);
  const aside = `${lock}.stale-mover`;
  const watch = onLstat(t, lock, [moveAside(lock, aside), putBack(lock, aside)]);
  let holder;
  store.withExclusiveWriter(() => { holder = JSON.parse(readFileSync(lock, "utf8")).pid; });
  watch.restore();
  assert.equal(watch.calls(), 2, "the create looked at the name again after the move");
  assert.equal(holder, process.pid, "inside, the lock at the name is this writer's");
  assert.equal(existsSync(lock), false, "released after the section");
  assert.equal(existsSync(aside), false);
});

test("a writer lock replaced by another process's live lock in that moment is contention: STORE_BUSY naming that holder, never READ_UNAVAILABLE; its lock stays", async (t) => {
  const { store, lock } = await history(t);
  const aside = `${lock}.stale-mover`;
  const theirs = JSON.stringify({ pid: process.ppid, hostname: hostname(), createdAt: Date.now(), pidNamespace: LOCK_PID_NAMESPACE });
  const watch = onLstat(t, lock, [() => { renameSync(lock, aside); writeFileSync(lock, theirs, { mode: 0o600 }); unlinkSync(aside); }]);
  let inside = false;
  let caught;
  try { store.withExclusiveWriter(() => { inside = true; }); } catch (error) { caught = error; }
  watch.restore();
  assert.equal(inside, false, "it never got in");
  assert.equal(caught?.code, "STORE_BUSY", `contention, not a read failure: ${caught?.code} ${caught?.message}`);
  assert.equal(caught.detail?.stale, false);
  assert.equal(caught.detail?.holder?.pid, process.ppid, "the refusal names the live holder");
  assert.doesNotMatch(caught.message, /ELOOP|symbolic link|Windows may have created/);
  assert.equal(readFileSync(lock, "utf8"), theirs, "the other process's lock is untouched");
});

test("control: a symbolic link put at the lock's name in that moment is still refused (MR-483), naming its target; nothing is created through it", { skip: LINK_SKIP }, async (t) => {
  const { dir, store, lock } = await history(t);
  const target = join(dir, "elsewhere"), aside = `${lock}.stale-mover`;
  const watch = onLstat(t, lock, [() => { renameSync(lock, aside); symlinkSync(target, lock); unlinkSync(aside); }]);
  let caught;
  try { store.withExclusiveWriter(() => {}); } catch (error) { caught = error; }
  watch.restore();
  assert.equal(caught?.code, "READ_UNAVAILABLE", String(caught?.message));
  assert.match(caught.message, /is a symbolic link; Windows may have created an empty file at /);
  assert.ok(caught.message.includes(target), "the refusal names the link's target");
  assert.equal(existsSync(target), false, "nothing was created through the link");
});

test("openNewLockFileAtName: a new lock moved aside and never put back is contention after the settle (EEXIST), never ELOOP, never a stray target", (t) => {
  assert.equal(typeof platform.openNewLockFileAtName, "function", "the lock create exists");
  const dir = workspace(t), lock = join(dir, "x.lock"), aside = `${lock}.aside`;
  const watch = onLstat(t, lock, [moveAside(lock, aside)]);
  const started = performance.now();
  let caught;
  try { platform.openNewLockFileAtName(lock); } catch (error) { caught = error; }
  const waited = performance.now() - started;
  watch.restore();
  assert.equal(caught?.code, "EEXIST", String(caught?.message));
  assert.equal(caught.contended, true);
  assert.equal(caught.strayTarget, undefined);
  assert.doesNotMatch(caught.message, /ELOOP|symbolic link|Windows may have created/);
  assert.ok(watch.calls() >= 1 && waited >= 250, `it looked again for a put-back before giving up (${Math.round(waited)} ms)`);
  assert.equal(existsSync(lock), false);
  assert.ok(existsSync(aside), "the moved file stays where the mover put it");
});

test("openNewLockFileAtName: another file at the name right after the create is contention at once (EEXIST); that file is left as it is", (t) => {
  assert.equal(typeof platform.openNewLockFileAtName, "function", "the lock create exists");
  const dir = workspace(t), lock = join(dir, "y.lock"), aside = `${lock}.aside`;
  const watch = onLstat(t, lock, [() => { renameSync(lock, aside); writeFileSync(lock, "theirs"); unlinkSync(aside); }]);
  let caught;
  try { platform.openNewLockFileAtName(lock); } catch (error) { caught = error; }
  watch.restore();
  assert.equal(caught?.code, "EEXIST", String(caught?.message));
  assert.equal(caught.strayTarget, undefined);
  assert.doesNotMatch(caught.message, /ELOOP|symbolic link/);
  assert.equal(readFileSync(lock, "utf8"), "theirs");
});

test("the witness-state lock moved aside and put back while it is created: the update goes through (was WITNESS_UNREADABLE)", (t) => {
  const dir = workspace(t), path = witnessStatePathFor(join(dir, "history.jsonl")), lock = `${path}.lock`, aside = `${lock}.mover`;
  // Windows (Astra 20261214T053604Z: the Windows-specific refusal and the intended final state): the lock is created with no
  // sharing and delete on close, so the mover's rename of the new lock is refused by the system (a sharing error) and the race
  // cannot happen; the mover's step catches its own error (w24r: it escaped through the create's lstat and was refused as an
  // unexaminable name). The create then finds its own file at the name, the update goes through, and nothing is left behind.
  let moverRefused;
  const steps = process.platform === "win32"
    ? [() => { try { renameSync(lock, aside); moverRefused = "moved"; renameSync(aside, lock); } catch (error) { moverRefused = error.code; } }]
    : [moveAside(lock, aside), putBack(lock, aside)];
  const watch = onLstat(t, lock, steps);
  let ran = false;
  const doc = updateWitnessState(path, undefined, () => { ran = true; return undefined; });
  watch.restore();
  if (process.platform === "win32") {
    assert.ok(["EBUSY", "EPERM", "EACCES"].includes(moverRefused), "the new lock cannot be moved aside while it is held (a sharing refusal): " + moverRefused);
    assert.equal(existsSync(aside), false, "nothing was moved aside");
  }
  assert.equal(ran, true, "the change ran under the lock");
  assert.ok(doc !== undefined);
  assert.equal(existsSync(lock), false, "released");
});

test("control: openNewFileAtName (a one-shot create, not a lock) still refuses another file at the name as ELOOP, and a plain race names no target", (t) => {
  const dir = workspace(t), path = join(dir, "z.tmp"), aside = `${path}.aside`;
  const watch = onLstat(t, path, [() => { renameSync(path, aside); writeFileSync(path, "other"); unlinkSync(aside); }]);
  let caught;
  try { platform.openNewFileAtName(path); } catch (error) { caught = error; }
  watch.restore();
  assert.equal(caught?.code, "ELOOP", String(caught?.message));
  assert.match(caught.message, /is not the new file \(the name cannot be examined, or another file is at it\); nothing was written/);
  assert.equal(caught.strayTarget, undefined);
  assert.doesNotMatch(caught.message, /symbolic link|Windows may have created/);
});
