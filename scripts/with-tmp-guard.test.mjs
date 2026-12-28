// scripts/with-tmp-guard.mjs: the mode of its temp folder (Coordinator ruling 20261126T061348Z). As root the folder is 0711, so a
// test can run a child as another OS user (uid 65534) that reaches a scratch folder below it, as the 9 tests that need root do; for
// any other user it stays 0700. At 0700 under root both tests fail.
//   node --test scripts/with-tmp-guard.test.mjs        (the second test needs root on Linux: sudo node --test ...)
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";

const GUARD = join(dirname(fileURLToPath(import.meta.url)), "with-tmp-guard.mjs");
const isRoot = process.getuid?.() === 0;
const guarded = (code) => spawnSync(process.execPath, [GUARD, "-e", code], { encoding: "utf8" });

test("the guard's temp folder is 0711 as root and 0700 for any other user", { skip: process.platform === "win32" ? "no POSIX modes on Windows" : false }, () => {
  const r = guarded('process.stdout.write((require("fs").statSync(process.env.TMPDIR).mode & 0o777).toString(8))');
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stdout, isRoot ? "711" : "700");
});

test("as root, a child running as uid 65534 reads a file in a scratch folder below the guard's temp folder", { skip: isRoot && process.platform === "linux" ? false : "needs root on Linux to run a child as another OS user; docs/TESTING.md says when it last ran" }, () => {
  const code = `const fs = require("fs"), path = require("path"), cp = require("child_process");
const d = fs.mkdtempSync(path.join(process.env.TMPDIR, "itg-")); fs.chmodSync(d, 0o755); fs.writeFileSync(path.join(d, "f"), "x", { mode: 0o644 });
const r = cp.spawnSync(process.execPath, ["-e", "process.stdout.write(require('fs').readFileSync(process.argv[1], 'utf8'))", "--", path.join(d, "f")], { uid: 65534, gid: 65534, cwd: d, encoding: "utf8" });
fs.rmSync(d, { recursive: true, force: true });
process.stdout.write(JSON.stringify({ status: r.status, stdout: r.stdout, error: r.error?.code ?? null, stderr: (r.stderr ?? "").slice(0, 300) }));`;
  const r = guarded(code);
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(JSON.parse(r.stdout).stdout, "x", `uid 65534 could not read the file: ${r.stdout}`);
});

const uid = process.geteuid?.();
test("a login that is not the account's own stops the run before anything is started; the account's own, none and an unreadable one do not", { skip: process.platform !== "linux" || isRoot ? "login numbers are read on Linux, and root is not stopped" : false }, (t) => {
  const dir = mkdtempSync(join(tmpdir(), "itg-login-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const mark = join(dir, "ran");
  const as = (login) => spawnSync(process.execPath, [GUARD, "-e", "require('fs').writeFileSync(" + JSON.stringify(mark) + ", '')"], { encoding: "utf8", env: { ...process.env, IRONTRELLIS_TEST_LOGIN_FOR_GUARD_SELFTEST: login } });
  for (const login of ["0", String(uid + 1)]) {
    const r = as(login);
    assert.equal(r.status, 1, r.stderr);
    assert.ok(r.stderr.startsWith("TEST_LOGIN_DIFFERS: this run belongs to account " + uid + ", but its login is account " + login + " "), r.stderr);
    assert.equal(r.stdout, "");
    assert.equal(existsSync(mark), false, "nothing was started");
  }
  for (const login of [String(uid), "4294967295", "", "x"]) {
    const r = as(login);
    assert.equal(r.status, 0, login + ": " + r.stderr);
    assert.equal(existsSync(mark), true, login);
    rmSync(mark);
  }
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

// The receipt (IRONTRELLIS_GUARD_RECEIPT_DIR): one small JSON file per run with, for the before and the after record of the real
// home, the file count and one combined sha256; no name, path or content. The fake home again, never the account's own.
{
  const { IRONTRELLIS_GUARD_RECEIPT_DIR: _outerReceipts, ...noReceiptEnv } = process.env;
  const setup = (t, { state = true } = {}) => {
    const { home } = withFakeHome(t, { state });
    const base = mkdtempSync(join(tmpdir(), "itg-receipt-"));
    t.after(() => rmSync(base, { recursive: true, force: true }));
    const dir = join(base, "receipts"); // absent at first: the guard makes it
    const run = (code, receiptDir = dir) => spawnSync(process.execPath, [GUARD, "-e", code], { encoding: "utf8",
      env: { ...noReceiptEnv, IRONTRELLIS_TEST_REAL_HOME_FOR_GUARD_SELFTEST: home, ...(receiptDir === null ? {} : { IRONTRELLIS_GUARD_RECEIPT_DIR: receiptDir }) } });
    /** Runs, and returns the one receipt that run added: its file name, its text and its parsed form. */
    const receiptOf = (code) => {
      const had = new Set(existsSync(dir) ? readdirSync(dir) : []);
      const r = run(code);
      const fresh = readdirSync(dir).filter((n) => !had.has(n));
      assert.equal(fresh.length, 1, "one receipt per run: " + JSON.stringify(fresh) + r.stderr);
      const text = readFileSync(join(dir, fresh[0]), "utf8");
      return { r, name: fresh[0], text, receipt: JSON.parse(text) };
    };
    return { home, base, dir, run, receiptOf };
  };
  // The combined hash, worked out here from the documented line format: JSON path, space, size, space, file sha256, newline; path order.
  const sha = (s) => createHash("sha256").update(s).digest("hex");
  const combined = (files) => sha(Object.keys(files).sort().map((p) => JSON.stringify(p) + " " + Buffer.byteLength(files[p]) + " " + sha(files[p]) + "\n").join(""));

  test("receipt: a run that changes nothing writes one receipt with the file count and the same combined hash before and after", (t) => {
    const { receiptOf } = setup(t);
    const { r, name, receipt } = receiptOf("0");
    assert.equal(r.status, 0, r.stderr);
    assert.match(name, /^guard-receipt-[0-9]+-[0-9]+-[0-9a-f]{8}\.json$/);
    const part = { read: true, present: true, files: 1, filesNotHashed: 0, sha256: combined({ "operator-state.json": "{}" }) };
    assert.deepEqual(receipt.before, part);
    assert.deepEqual(receipt.after, part);
    assert.equal(receipt.changeReported, false);
    assert.equal(receipt.selfTestHome, true);
    assert.equal(receipt.format, "irontrellis-guard-receipt-1");
    assert.deepEqual(Object.keys(receipt).sort(), ["after", "at", "before", "changeReported", "format", "selfTestHome"]);
    // A second unchanged run: another receipt, the same hash.
    const again = receiptOf("0");
    assert.notEqual(again.name, name);
    assert.deepEqual(again.receipt.before, part);
    assert.deepEqual(again.receipt.after, part);
  });

  test("receipt: no file name, path or content in it (a home with telling names, a nested file and a marker as content)", (t) => {
    const { home, base, receiptOf } = setup(t);
    mkdirSync(join(home, ".irontrellis", "projects", "SECRETDIRNAME"));
    writeFileSync(join(home, ".irontrellis", "projects", "SECRETDIRNAME", "SECRETFILENAME.json"), "SECRETCONTENT");
    const { r, name, text, receipt } = receiptOf("require('fs').writeFileSync(" + js(join(home, ".irontrellis", "ADDEDNAME")) + ", 'ADDEDCONTENT')");
    assert.equal(r.status, 1, "the guard still fails the run that changed the home: " + r.stderr);
    assert.equal(receipt.before.files, 2);
    assert.equal(receipt.after.files, 3);
    for (const telling of ["SECRETDIRNAME", "SECRETFILENAME", "SECRETCONTENT", "ADDEDNAME", "ADDEDCONTENT", "operator-state", "projects", ".irontrellis", home, base, tmpdir(), "/", "\\"])
      assert.equal((text + name).includes(telling), false, "the receipt or its name holds " + JSON.stringify(telling) + ": " + text);
    // Every value is a boolean, a count, a 64-hex hash, the format name or the time: nothing else can carry a name.
    const values = [];
    JSON.stringify(receipt, (k, v) => { if (v === null || typeof v !== "object") values.push([k, v]); return v; });
    for (const [k, v] of values) {
      if (typeof v === "boolean" || (typeof v === "number" && Number.isInteger(v) && v >= 0)) continue;
      if (k === "sha256") { assert.match(v, /^[0-9a-f]{64}$/); continue; }
      if (k === "format") { assert.equal(v, "irontrellis-guard-receipt-1"); continue; }
      if (k === "at") { assert.match(v, /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/); continue; }
      assert.fail("an unexpected value in the receipt: " + k + " = " + JSON.stringify(v));
    }
  });

  test("receipt: the combined hash changes when a file is added, changed (same size) or removed, with the counts; and not otherwise", (t) => {
    const { home, receiptOf } = setup(t);
    const state = join(home, ".irontrellis");
    const h0 = combined({ "operator-state.json": "{}" });
    const added = receiptOf("require('fs').writeFileSync(" + js(join(state, "projects", "x.json")) + ", 'abc')").receipt;
    const h1 = combined({ "operator-state.json": "{}", "projects/x.json": "abc" });
    assert.deepEqual([added.before.files, added.before.sha256, added.after.files, added.after.sha256, added.changeReported], [1, h0, 2, h1, true]);
    assert.notEqual(h0, h1);
    const same = receiptOf("0").receipt; // nothing changed since: before and after both the last "after"
    assert.deepEqual([same.before.files, same.before.sha256, same.after.files, same.after.sha256, same.changeReported], [2, h1, 2, h1, false]);
    const changed = receiptOf("require('fs').writeFileSync(" + js(join(state, "projects", "x.json")) + ", 'abd')").receipt; // one byte, same size
    const h2 = combined({ "operator-state.json": "{}", "projects/x.json": "abd" });
    assert.deepEqual([changed.before.files, changed.before.sha256, changed.after.files, changed.after.sha256, changed.changeReported], [2, h1, 2, h2, true]);
    assert.notEqual(h1, h2);
    const removed = receiptOf("require('fs').rmSync(" + js(join(state, "operator-state.json")) + ")").receipt;
    const h3 = combined({ "projects/x.json": "abd" });
    assert.deepEqual([removed.before.files, removed.before.sha256, removed.after.files, removed.after.sha256, removed.changeReported], [2, h2, 1, h3, true]);
    // The run's own temp folder and its own home are not the real home: writing there leaves the hash alone.
    const own = receiptOf("const fs = require('fs'), p = require('path'); const f = p.join(process.env.TMPDIR, 'own'); fs.writeFileSync(f, 'x'); fs.rmSync(f); fs.writeFileSync(p.join(process.env.IRONTRELLIS_HOME, 'y'), 'x')");
    assert.equal(own.r.status, 0, own.r.stderr);
    assert.deepEqual([own.receipt.before.sha256, own.receipt.after.sha256, own.receipt.changeReported], [h3, h3, false]);
  });

  test("receipt: an absent real home is recorded as absent with no files; one made during the run shows in the after record", (t) => {
    const { home, receiptOf } = setup(t, { state: false });
    const none = { read: true, present: false, files: 0, filesNotHashed: 0, sha256: sha("") };
    const absent = receiptOf("0");
    assert.equal(absent.r.status, 0, absent.r.stderr);
    assert.deepEqual([absent.receipt.before, absent.receipt.after, absent.receipt.changeReported], [none, none, false]);
    // An empty folder holds no file: the same count and hash, but present, and the guard's own verdict reports the change.
    const made = receiptOf("require('fs').mkdirSync(" + js(join(home, ".irontrellis")) + ")");
    assert.equal(made.r.status, 1);
    assert.deepEqual([made.receipt.before, made.receipt.after, made.receipt.changeReported], [none, { ...none, present: true }, true]);
  });

  test("receipt: without the variable (or with it empty) no receipt is written and the run's output and exit are the same", (t) => {
    const { home, dir, base, run } = setup(t);
    writeFileSync(join(home, ".irontrellis", "y"), "0"); // there before, so each of the three runs reports the same line: changed y
    const change = "require('fs').writeFileSync(" + js(join(home, ".irontrellis", "y")) + ", String(1)); process.stdout.write('out'); process.exit(3)";
    const withIt = run(change), without = run(change, null), empty = run(change, "");
    assert.equal(readdirSync(dir).length, 1, "only the run with the variable wrote a receipt");
    assert.deepEqual(readdirSync(base), ["receipts"]);
    assert.equal(without.status, 3);
    assert.match(without.stderr, /^REAL-HOME-CHANGED: .*: changed y$/m);
    assert.deepEqual([withIt.status, withIt.stdout, withIt.stderr], [without.status, without.stdout, without.stderr], "the receipt adds no output line and keeps the exit");
    assert.deepEqual([empty.status, empty.stdout, empty.stderr], [without.status, without.stdout, without.stderr]);
    const clean = run("0", null);
    assert.deepEqual([clean.status, clean.stdout, clean.stderr], [0, "", ""]);
    assert.deepEqual([run("0").status, run("0").stdout, run("0").stderr], [0, "", ""]);
  });

  test("receipt: a receipt that cannot be written fails a passing run (TMP-GUARD-FAILED); a failing run keeps its own exit", (t) => {
    const { base, run } = setup(t);
    const blocked = join(base, "a-file");
    writeFileSync(blocked, "");
    const ok = run("0", join(blocked, "receipts"));
    assert.equal(ok.status, 1, ok.stderr);
    assert.match(ok.stderr, /^TMP-GUARD-FAILED: could not write the guard receipt in .*a-file.receipts: (ENOTDIR|ENOENT|EEXIST) /m);
    const failing = run("process.exit(3)", join(blocked, "receipts"));
    assert.equal(failing.status, 3);
    assert.match(failing.stderr, /^TMP-GUARD-FAILED: could not write the guard receipt in /m);
  });
}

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
