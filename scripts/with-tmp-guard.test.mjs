// scripts/with-tmp-guard.mjs: the mode of its temp folder (Coordinator ruling 20261126T061348Z). As root the folder is 0711, so a
// test can run a child as another OS user (uid 65534) that reaches a scratch folder below it, as the 9 tests that need root do; for
// any other user it stays 0700. At 0700 under root both tests fail.
//   node --test scripts/with-tmp-guard.test.mjs        (the second test needs root on Linux: sudo node --test ...)
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";

const GUARD = join(dirname(fileURLToPath(import.meta.url)), "with-tmp-guard.mjs");
const isRoot = process.getuid?.() === 0;
const guarded = (code) => spawnSync(process.execPath, [GUARD, "-e", code], { encoding: "utf8" });

test("the guard's temp folder is 0711 as root and 0700 for any other user", { skip: process.platform === "win32" ? "no POSIX modes on Windows" : false }, () => {
  const r = guarded('process.stdout.write((require("fs").statSync(process.env.TMPDIR).mode & 0o777).toString(8))');
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stdout, isRoot ? "711" : "700");
});

test("as root, a child running as uid 65534 reads a file in a scratch folder below the guard's temp folder", { skip: isRoot && process.platform === "linux" ? false : "needs root on Linux to run a child as another OS user: runs in the root VM job at the final head (skips-01 PLAN.md, run R, receipt root/scripts-with-tmp-guard.tap)" }, () => {
  const code = `const fs = require("fs"), path = require("path"), cp = require("child_process");
const d = fs.mkdtempSync(path.join(process.env.TMPDIR, "itg-")); fs.chmodSync(d, 0o755); fs.writeFileSync(path.join(d, "f"), "x", { mode: 0o644 });
const r = cp.spawnSync(process.execPath, ["-e", "process.stdout.write(require('fs').readFileSync(process.argv[1], 'utf8'))", "--", path.join(d, "f")], { uid: 65534, gid: 65534, cwd: d, encoding: "utf8" });
fs.rmSync(d, { recursive: true, force: true });
process.stdout.write(JSON.stringify({ status: r.status, stdout: r.stdout, error: r.error?.code ?? null, stderr: (r.stderr ?? "").slice(0, 300) }));`;
  const r = guarded(code);
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(JSON.parse(r.stdout).stdout, "x", `uid 65534 could not read the file: ${r.stdout}`);
});

// MR-464 (the Coordinator's rule, 2026-12-07): a run that changes the real account's IronTrellis home fails. The real home is a fake
// one here, through the guard's self-test seam (IRONTRELLIS_TEST_REAL_HOME_FOR_GUARD_SELFTEST); never the account's own.
const withFakeHome = (t, { state = true } = {}) => {
  const home = mkdtempSync(join(tmpdir(), "itg-home-"));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  if (state) { mkdirSync(join(home, ".irontrellis", "projects"), { recursive: true }); writeFileSync(join(home, ".irontrellis", "operator-state.json"), "{}"); }
  const run = (code) => spawnSync(process.execPath, [GUARD, "-e", code], { encoding: "utf8", env: { ...process.env, IRONTRELLIS_TEST_REAL_HOME_FOR_GUARD_SELFTEST: home } });
  return { home, run };
};
const js = (s) => JSON.stringify(s);

test("MR-464: a test that writes into the real IronTrellis home fails the run, naming what changed (stderr and a TAP comment)", (t) => {
  const { home, run } = withFakeHome(t);
  const added = run("require('fs').writeFileSync(" + js(join(home, ".irontrellis", "projects", "x.json")) + ", '{}')");
  assert.equal(added.status, 1, added.stderr);
  assert.match(added.stderr, /^REAL-HOME-CHANGED: the tests changed the real IronTrellis home .*\.irontrellis \(1 path\); .*: added projects\/x\.json$/m);
  assert.match(added.stdout, /^# REAL-HOME-CHANGED: /m);
  const changed = run("require('fs').writeFileSync(" + js(join(home, ".irontrellis", "operator-state.json")) + ", '{\"a\":1}')");
  assert.equal(changed.status, 1); assert.match(changed.stderr, /changed operator-state\.json/);
  const removed = run("require('fs').rmSync(" + js(join(home, ".irontrellis", "operator-state.json")) + ")");
  assert.equal(removed.status, 1); assert.match(removed.stderr, /removed operator-state\.json/);
  const failing = run("require('fs').writeFileSync(" + js(join(home, ".irontrellis", "y")) + ", ''); process.exit(3)");
  assert.equal(failing.status, 3, "a failing test run keeps its own exit"); assert.match(failing.stderr, /REAL-HOME-CHANGED/);
});

test("MR-464: a test that writes only into its own home passes; an absent real IronTrellis home that stays absent is fine; one created during the run fails", (t) => {
  const { run } = withFakeHome(t);
  const own = run("const fs = require('fs'), p = require('path'); const h = fs.mkdtempSync(p.join(process.env.TMPDIR, 'own-')); fs.mkdirSync(p.join(h, '.irontrellis')); fs.writeFileSync(p.join(h, '.irontrellis', 'x'), ''); fs.rmSync(h, { recursive: true })");
  assert.equal(own.status, 0, own.stderr); assert.doesNotMatch(own.stderr + own.stdout, /REAL-HOME-CHANGED/);
  const absent = withFakeHome(t, { state: false });
  assert.equal(absent.run("0").status, 0);
  const created = absent.run("require('fs').mkdirSync(" + js(join(absent.home, ".irontrellis")) + ")");
  assert.equal(created.status, 1); assert.match(created.stderr, /added \./);
});
