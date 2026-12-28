// MR-481 (the sweep; Coordinator ruling: "a skip isn't a pass"): core operator-records.ts writerSudo, not on Linux. Root whose
// home folder cannot be examined: 4206473b answered "not sudo", so its records went to HOME's folder (another account's, under
// sudo). Now it answers sudo: the account database's home, root's own. Two arms reach it on every host through the operator
// seams (uid 0 and the platform); one runs as REAL root (LANE-2b, once, receipts on the Mac) with HOME where nothing is.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
const { writerSudo } = await import("../dist/operator-records.js");

/** Runs `fn` with these operator seams and HOME (USERPROFILE on Windows), then puts them back. */
function withEnv(seams, home, fn) {
  const saved = { F25: process.env.IRONTRELLIS_TEST_F25, HOME: process.env.HOME, USERPROFILE: process.env.USERPROFILE };
  if (seams === undefined) delete process.env.IRONTRELLIS_TEST_F25; else process.env.IRONTRELLIS_TEST_F25 = JSON.stringify(seams);
  process.env.HOME = home; process.env.USERPROFILE = home;
  try { return fn(); } finally {
    for (const [k, v] of [["IRONTRELLIS_TEST_F25", saved.F25], ["HOME", saved.HOME], ["USERPROFILE", saved.USERPROFILE]]) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
  }
}
/** statSync at `at` throws `code` (what a folder this account cannot examine gives); the product reads fs.statSync. */
function statFails(t, at, code) {
  const real = fs.statSync;
  fs.statSync = function (p, ...rest) { if (typeof p === "string" && resolve(p) === resolve(at)) throw Object.assign(new Error(`${code}: stand-in, stat '${p}'`), { code, syscall: "stat", path: p }); return real.call(this, p, ...rest); };
  syncBuiltinESMExports();
  t.after(() => { fs.statSync = real; syncBuiltinESMExports(); });
}
const ROOT_ON_MAC = { platform: "darwin", user: { username: "root", uid: 0, homedir: "/var/root" } };

for (const code of ["EACCES", "EPERM", "EIO"]) {
  test(`MR-481 writerSudo (not Linux), ${code}: root whose home folder cannot be examined answers sudo (the account database's home), never HOME's folder`, (t) => {
    const home = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr481-home-")));
    t.after(() => fs.rmSync(home, { recursive: true, force: true }));
    statFails(t, home, code);
    const got = withEnv(ROOT_ON_MAC, home, () => writerSudo());
    assert.equal(got.sudo, true, "sudo (4206473b: not sudo, so HOME's folder: another account's under sudo)");
  });
}

test("MR-481 writerSudo control: root whose HOME is root's own folder is not sudo; one whose HOME is another account's folder is", { skip: process.platform === "win32" && "Windows folders carry no POSIX owner (stat's uid is 0 for every folder)" }, (t) => {
  assert.equal(withEnv(ROOT_ON_MAC, "/", () => writerSudo()).sudo, false, "HOME / (owned by root): not sudo");
  if (process.getuid?.() !== 0) {
    const mine = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr481-home-")));
    t.after(() => fs.rmSync(mine, { recursive: true, force: true }));
    assert.equal(withEnv(ROOT_ON_MAC, mine, () => writerSudo()).sudo, true, "HOME owned by another account: sudo");
  }
});

test("MR-481 writerSudo, REAL root (LANE-2b, once): HOME where nothing is (ENOENT) answers sudo, never HOME", { skip: process.getuid?.() !== 0 && "needs real uid 0; the seamed arms above run everywhere; docs/TESTING.md says when it last ran" }, () => {
  // Only the platform is seamed (the not-Linux branch); the account is the real one: root.
  const got = withEnv({ platform: "darwin" }, "/nonexistent-mr481/home", () => writerSudo());
  assert.equal(got.sudo, true, "sudo (4206473b: not sudo)");
});
