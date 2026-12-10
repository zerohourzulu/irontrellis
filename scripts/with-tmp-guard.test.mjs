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

// IRONTRELLIS_TEST_TIMEOUT_MS (Coordinator, 10 Dec 2026): the guard gives the runner --test-timeout=<ms> (Node refuses it in
// NODE_OPTIONS), so a hung test is cut and named; a test's own timeout still wins; without the variable nothing changes. Node 24
// or later only: on Node 22 the flag bounds whole files and overrides the tests' own timeouts, so there the guard uses
// IRONTRELLIS_TEST_FILE_TIMEOUT_MS instead (a per-file bound) and ignores IRONTRELLIS_TEST_TIMEOUT_MS. No --test-force-exit (P11).
{
  const ON = Number(process.versions.node.split(".")[0]) >= 24;
  const node24 = ON ? false : "Node 22: IRONTRELLIS_TEST_TIMEOUT_MS is not used there (the flag bounds whole files); see the Node 22 tests";
  const node22 = ON ? "Node 24 or later: IRONTRELLIS_TEST_FILE_TIMEOUT_MS is not used there; see the per-test bound's tests" : false;
  const { NODE_TEST_CONTEXT: _outer, IRONTRELLIS_TEST_TIMEOUT_MS: _o1, IRONTRELLIS_TEST_FILE_TIMEOUT_MS: _o2, ...outerEnv } = process.env;
  const runFile = (body, env) => {
    const dir = mkdtempSync(join(tmpdir(), "itg-timeout-"));
    try {
      writeFileSync(join(dir, "t.test.mjs"), 'import test from "node:test";\n' + body + "\n");
      return spawnSync(process.execPath, [GUARD, "--test", join(dir, "t.test.mjs")], { encoding: "utf8", env: { ...outerEnv, ...env }, timeout: 60_000 });
    } finally { rmSync(dir, { recursive: true, force: true }); }
  };
  const SLEEP = 'test("sleeps 3 s", async () => { await new Promise((r) => setTimeout(r, 3000)); });';
  const TWO = SLEEP + '\ntest("sleeps 3 s more", async () => { await new Promise((r) => setTimeout(r, 3000)); });';
  test("Node 22: IRONTRELLIS_TEST_TIMEOUT_MS is not used (a 3 s test passes at 500)", { skip: node22 }, () => {
    const r = runFile(SLEEP, { IRONTRELLIS_TEST_TIMEOUT_MS: "500" });
    assert.equal(r.status, 0, r.stdout + r.stderr);
  });
  test("Node 22: IRONTRELLIS_TEST_FILE_TIMEOUT_MS cuts a file whose tests together run past it (two 3 s tests at 4500), named", { skip: node22 }, () => {
    const r = runFile(TWO, { IRONTRELLIS_TEST_FILE_TIMEOUT_MS: "4500" });
    assert.equal(r.status, 1, r.stdout + r.stderr);
    assert.match(r.stdout, /not ok 1 - .*t\.test\.mjs/);
    assert.match(r.stdout, /test timed out after 4500ms/);
  });
  test("Node 22: a file under IRONTRELLIS_TEST_FILE_TIMEOUT_MS passes (two 3 s tests at 20000)", { skip: node22 }, () => {
    const r = runFile(TWO, { IRONTRELLIS_TEST_FILE_TIMEOUT_MS: "20000" });
    assert.equal(r.status, 0, r.stdout + r.stderr);
  });

  test("Node 24 or later: IRONTRELLIS_TEST_FILE_TIMEOUT_MS is not used (a 3 s test passes at 500)", { skip: node24 }, () => {
    const r = runFile(SLEEP, { IRONTRELLIS_TEST_FILE_TIMEOUT_MS: "500" });
    assert.equal(r.status, 0, r.stdout + r.stderr);
  });
  test("IRONTRELLIS_TEST_TIMEOUT_MS cuts a test that runs past it, and names it as timed out", { skip: node24 }, () => {
    const r = runFile(SLEEP, { IRONTRELLIS_TEST_TIMEOUT_MS: "500" });
    assert.equal(r.status, 1, r.stdout + r.stderr);
    assert.match(r.stdout, /test timed out after 500ms/);
  });
  test("control: without either variable (or with values that are not positive integers) the same test passes", () => {
    for (const v of [undefined, "", "0", "5m"]) {
      const env = v === undefined ? {} : { IRONTRELLIS_TEST_TIMEOUT_MS: v, IRONTRELLIS_TEST_FILE_TIMEOUT_MS: v };
      const { IRONTRELLIS_TEST_TIMEOUT_MS: _x, IRONTRELLIS_TEST_FILE_TIMEOUT_MS: _y, ...base } = outerEnv;
      const r = spawnSync(process.execPath, [GUARD, "-e", "0"], { encoding: "utf8", env: { ...base, ...env } });
      assert.equal(r.status, 0, JSON.stringify(env) + r.stderr);
      const t = runFile(SLEEP, env);
      assert.equal(t.status, 0, JSON.stringify(env) + t.stdout + t.stderr);
    }
  });
  // P11: the guard does NOT add --test-force-exit. With it, Node ends the file's process once the tests registered so far have
  // finished, so tests registered after a later top-level await are lost (cancelled on Node 24, not run and not reported on Node 22).
  const LATE = 'test("first, before the await", () => {});\nawait new Promise((r) => setTimeout(r, 50));\nfor (const n of [1, 2, 3]) test("registered after the await " + n, () => {});';
  test("a file that registers tests after a later top-level await keeps them all with the bound set (the guard adds no --test-force-exit)", () => {
    const r = runFile(LATE, { IRONTRELLIS_TEST_TIMEOUT_MS: "60000", IRONTRELLIS_TEST_FILE_TIMEOUT_MS: "60000" });
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.match(r.stdout, /(ℹ|#) pass 4\b/, "all four tests ran and passed: " + r.stdout.slice(-400));
    assert.match(r.stdout, /(ℹ|#) cancelled 0\b/);
  });
  test("contrast: the same file with --test-force-exit loses the tests registered after the await", () => {
    const dir = mkdtempSync(join(tmpdir(), "itg-late-"));
    try {
      writeFileSync(join(dir, "t.test.mjs"), 'import test from "node:test";\n' + LATE + "\n");
      const r = spawnSync(process.execPath, ["--test-force-exit", "--test", join(dir, "t.test.mjs")], { encoding: "utf8", env: outerEnv, timeout: 60_000 });
      assert.doesNotMatch(r.stdout, /(ℹ|#) pass 4\b/, "with force-exit not all four ran: " + r.stdout.slice(-400));
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  test("a test's own timeout still wins over IRONTRELLIS_TEST_TIMEOUT_MS", { skip: node24 }, () => {
    const r = runFile('test("sleeps 3 s with its own 20 s", { timeout: 20_000 }, async () => { await new Promise((r) => setTimeout(r, 3000)); });', { IRONTRELLIS_TEST_TIMEOUT_MS: "500" });
    assert.equal(r.status, 0, r.stdout + r.stderr);
  });
}
