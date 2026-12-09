// The format-1 generator wrapper (scripts/run-v1-generator.mjs) removes only the scratch its own run created: scratch
// that was there before is refused, never deleted; a second concurrent run refuses; SIGINT, SIGTERM and SIGHUP reach
// the generator, the wrapper cleans up and ends by the same signal; after a SIGKILL the next run refuses with the paths.
//
// Each test copies the wrapper into a temporary root (it finds the generator relative to itself) with a stand-in
// generator that creates both scratch paths and then exits or waits, so the frozen generator is never touched.
//   node --test scripts/run-v1-generator.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { copyFileSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const WRAPPER = fileURLToPath(new URL("./run-v1-generator.mjs", import.meta.url));
const WORK = "conformance/v1/.work";
const MARKER = "packages/reference-0.2/tests/fixtures/handover-history.jsonl.migrated";
const LOCK = ".run-v1-generator.lock";
const POSIX = process.platform !== "win32";

// The stand-in: records that it ran, creates both scratch paths, then exits with FAKE_EXIT or waits for a `release` file.
const GENERATOR = `import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
writeFileSync(join(root, "ran"), process.argv.slice(2).join(" "));
mkdirSync(join(root, ${JSON.stringify(WORK)}), { recursive: true });
writeFileSync(join(root, ${JSON.stringify(WORK)}, "child-pid"), String(process.pid));
writeFileSync(join(root, ${JSON.stringify(MARKER)}), "marker");
if (process.env.FAKE_EXIT !== undefined) process.exit(Number(process.env.FAKE_EXIT));
// Exits when released, or when the test removed its root (a failed test never leaves it waiting).
setInterval(() => { if (existsSync(join(root, "release"))) process.exit(0); if (!existsSync(join(root, "scripts"))) process.exit(1); }, 20);
`;

function fakeRoot(t) {
  const root = mkdtempSync(join(tmpdir(), "irontrellis-v1wrap-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  mkdirSync(join(root, "scripts"));
  copyFileSync(WRAPPER, join(root, "scripts", "run-v1-generator.mjs"));
  mkdirSync(join(root, "conformance", "v1"), { recursive: true });
  writeFileSync(join(root, "conformance", "v1", "generate.mjs"), GENERATOR);
  mkdirSync(join(root, "packages", "reference-0.2", "tests", "fixtures"), { recursive: true });
  return root;
}
const p = (root, ...parts) => join(root, ...parts);
/** Starts the wrapper; resolves {code, signal, stderr} when it ends (killed after 30 s if it hangs). */
function start(root, env = {}) {
  const child = spawn(process.execPath, [p(root, "scripts/run-v1-generator.mjs"), "--check"], { cwd: root, env: { ...process.env, ...env }, stdio: ["ignore", "ignore", "pipe"] });
  let stderr = "";
  child.stderr.on("data", (d) => { stderr += d; });
  const done = new Promise((resolve) => {
    const timer = setTimeout(() => child.kill("SIGKILL"), 30_000);
    child.on("exit", (code, signal) => { clearTimeout(timer); resolve({ code, signal, stderr }); });
  });
  return { child, done };
}
const until = async (check, what) => {
  const deadline = Date.now() + 15_000;
  while (!check()) { assert.ok(Date.now() < deadline, `timed out waiting for ${what}`); await new Promise((r) => setTimeout(r, 20)); }
};
const alive = (pid) => { try { process.kill(pid, 0); return true; } catch { return false; } };
const clean = (root) => [WORK, MARKER, LOCK].filter((path) => existsSync(p(root, path)));

test("a run that ends: the generator's exit code is kept, and the scratch it created and the lock are removed", async (t) => {
  const root = fakeRoot(t);
  const r = await start(root, { FAKE_EXIT: "3" }).done;
  assert.deepEqual([r.code, r.signal], [3, null], r.stderr);
  assert.equal(readFileSync(p(root, "ran"), "utf8"), "--check", "the arguments reach the generator");
  assert.deepEqual(clean(root), []);
  assert.deepEqual([(await start(root, { FAKE_EXIT: "0" }).done).code, clean(root)], [0, []], "a second run goes ahead");
});

for (const [label, path] of [["the .work directory", WORK], ["the .migrated marker", MARKER]]) {
  test(`${label} existing before the run is refused and kept; the generator does not run`, async (t) => {
    const root = fakeRoot(t);
    if (path === WORK) { mkdirSync(p(root, WORK), { recursive: true }); writeFileSync(p(root, WORK, "preexisting-sentinel"), "keep me"); }
    else writeFileSync(p(root, MARKER), "keep me");
    const r = await start(root, { FAKE_EXIT: "0" }).done;
    assert.equal(r.code, 2);
    assert.match(r.stderr, /existed before this run.*nothing was run or removed/);
    assert.equal(existsSync(p(root, "ran")), false, "the generator did not run");
    assert.equal(readFileSync(path === WORK ? p(root, WORK, "preexisting-sentinel") : p(root, MARKER), "utf8"), "keep me");
    assert.equal(existsSync(p(root, LOCK)), false, "the refusing run released its lock");
  });
}

test("a symlink at either scratch path (dangling or not) is refused and kept; the generator does not run", { skip: !POSIX && "POSIX symlinks" }, async (t) => {
  for (const path of [WORK, MARKER]) {
    for (const target of ["does-not-exist", "real-target"]) {
      const root = fakeRoot(t);
      if (target === "real-target") writeFileSync(p(root, "real-target"), "keep me");
      symlinkSync(p(root, target), p(root, path));
      const r = await start(root, { FAKE_EXIT: "0" }).done;
      assert.equal(r.code, 2, `${path} -> ${target}: ${r.stderr}`);
      assert.match(r.stderr, /existed before this run.*nothing was run or removed/);
      assert.equal(existsSync(p(root, "ran")), false, "the generator did not run");
      assert.ok(lstatSync(p(root, path)).isSymbolicLink(), `${path} -> ${target}: the symlink is kept`);
      if (target === "real-target") assert.equal(readFileSync(p(root, "real-target"), "utf8"), "keep me");
    }
  }
});

test("a second run while one is active refuses and removes nothing; the first then finishes and cleans up", async (t) => {
  const root = fakeRoot(t);
  const first = start(root);
  await until(() => existsSync(p(root, WORK, "child-pid")), "the first run's generator");
  const second = await start(root, { FAKE_EXIT: "0" }).done;
  assert.equal(second.code, 2);
  assert.match(second.stderr, /\.run-v1-generator\.lock exists .*another run is active/);
  assert.ok(existsSync(p(root, WORK, "child-pid")) && existsSync(p(root, MARKER)), "the active run's scratch is untouched");
  writeFileSync(p(root, "release"), "");
  assert.equal((await first.done).code, 0);
  assert.deepEqual(clean(root), []);
});

for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"]) {
  test(`${signal} to the wrapper reaches the generator; the wrapper cleans up and ends by ${signal}`, { skip: !POSIX && "POSIX signals" }, async (t) => {
    const root = fakeRoot(t);
    const run = start(root);
    await until(() => existsSync(p(root, WORK, "child-pid")), "the generator");
    const childPid = Number(readFileSync(p(root, WORK, "child-pid"), "utf8"));
    run.child.kill(signal); // the wrapper only, not its process group
    const r = await run.done;
    assert.deepEqual([r.code, r.signal], [null, signal], r.stderr);
    assert.deepEqual(clean(root), [], "scratch and lock removed");
    await until(() => !alive(childPid), "the generator to exit");
  });
}

test("after a SIGKILL nothing can clean up: the next run refuses, names the paths to remove, and deletes nothing", { skip: !POSIX && "POSIX signals" }, async (t) => {
  const root = fakeRoot(t);
  const run = start(root);
  await until(() => existsSync(p(root, WORK, "child-pid")), "the generator");
  const childPid = Number(readFileSync(p(root, WORK, "child-pid"), "utf8"));
  t.after(() => { try { process.kill(childPid, "SIGKILL"); } catch { /* gone */ } });
  run.child.kill("SIGKILL");
  assert.equal((await run.done).signal, "SIGKILL");
  process.kill(childPid, "SIGKILL"); // the orphaned generator
  await until(() => !alive(childPid), "the orphaned generator to exit");
  const next = await start(root, { FAKE_EXIT: "0" }).done;
  assert.equal(next.code, 2);
  assert.match(next.stderr, /one was killed before it could clean up.*remove by hand: \.run-v1-generator\.lock, conformance\/v1\/\.work, packages\/reference-0\.2/);
  assert.deepEqual(clean(root), [WORK, MARKER, LOCK], "everything is left for the operator to inspect");
});
