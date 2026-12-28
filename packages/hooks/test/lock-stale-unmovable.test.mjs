// A stale lock file that cannot be moved aside: on Windows another program that has it open is enough (EPERM, EBUSY). The hook took
// every failed rename for "another copy moved it first" and tried again at once, without a pause and past its time limit, until the
// host stopped it. Now it waits as for a held lock: with the pause, to the limit. No product seam: node:fs is patched.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
const { tracked } = await import("./support/tmp.mjs");
const paths = await import("../dist/paths.js");

/** A stale lock whose move fails with `code` for the first `times` tries (a number, so that the old endless loop ends in a red run). */
function staleLock(t, code, times) {
  const dir = fs.realpathSync(tracked(fs.mkdtempSync(join(tmpdir(), "irontrellis-hook-unmovable-"))));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const lock = join(dir, "x.lock"), old = new Date(Date.now() - 3_600_000), real = fs.renameSync, state = { lock, tries: 0 };
  fs.writeFileSync(lock, "left by a killed copy\n", { mode: 0o600 });
  fs.utimesSync(lock, old, old);
  fs.renameSync = function (from, ...rest) {
    if (String(from) === lock && state.tries < times) { state.tries += 1; throw Object.assign(new Error(`${code}: stand-in, rename`), { code, syscall: "rename" }); }
    return real.call(this, from, ...rest);
  };
  syncBuiltinESMExports();
  t.after(() => { fs.renameSync = real; syncBuiltinESMExports(); });
  return state;
}

for (const code of ["EPERM", "EBUSY"]) {
  test(`withLockFile, ${code}: a stale lock that cannot be moved ends at the time limit, with pauses; nothing runs and the lock stays`, async (t) => {
    const s = staleLock(t, code, 5_000);
    let ran = false, thrown;
    try { await paths.withLockFile(s.lock, () => { ran = true; }, { waitMs: 300 }); } catch (error) { thrown = error; }
    assert.equal(ran, false, `the section did not run (before: after ${s.tries} tries without a pause)`);
    assert.equal(thrown?.code, "PRIVATE_FILE_REFUSED", String(thrown?.message ?? thrown));
    assert.match(thrown.message, /^timed out waiting for a lock file/);
    assert.ok(s.tries >= 2 && s.tries < 100, `${s.tries} tries in 300 ms`);
    assert.equal(fs.existsSync(s.lock), true);
  });
}

test("withLockFile: with no time to wait, a stale lock that cannot be moved counts as held, after one try", async (t) => {
  const s = staleLock(t, "EPERM", 5_000);
  assert.equal(await paths.withLockFile(s.lock, () => "ran", { waitMs: 0, held: () => "held" }), "held");
  assert.equal(s.tries, 1);
});

test("withLockFile: a stale lock that can be moved again a moment later is taken over, as before", async (t) => {
  const s = staleLock(t, "EBUSY", 3);
  assert.equal(await paths.withLockFile(s.lock, () => "ran", { waitMs: 5_000 }), "ran");
  assert.equal(fs.existsSync(s.lock), false, "released at the end");
});
