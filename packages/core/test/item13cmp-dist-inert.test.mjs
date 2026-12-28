// Item 13 compare, DESIGN-COMPARE-01 CT18 (carried over from option A's inert-build test): the BUILT package (dist), loaded as a
// user loads it (no --conditions=irontrellis-test): "#test-seams" resolves to dist/seams-inert.js, no test hook is registered,
// so none of the compare prototype's test settings (chunk size, minimum, bound, faults, short reads, barriers, mutants, backing
// tracking, the store listing) can be set; the test-only environment setting IRONTRELLIS_TEST_KEPT_HISTORY is read by no built
// module; the product chunk size and minimum hold. The same program with the test condition is the contrast. Needs the
// package built (pnpm -r build); a missing build is not a pass.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const CORE = fileURLToPath(new URL("..", import.meta.url));
const DIST = join(CORE, "dist");
const PROGRAM = [
  'const out = { resolved: import.meta.resolve("#test-seams") };',
  'const seams = await import(out.resolved);',
  'out.hooks = Object.getOwnPropertyNames(seams.TEST_HOOKS);',
  'out.counters = Object.getOwnPropertyNames(seams.STORE_COUNTERS);',
  'const m = await import(new URL("./dist/kept-history.js", "file://" + process.cwd() + "/").href);',
  'const s = await import(new URL("./dist/store.js", "file://" + process.cwd() + "/").href);',
  'out.exported = [...Object.keys(m), ...Object.keys(s)].filter((name) => /ForTests/.test(name));',
  'out.forced = typeof seams.TEST_HOOKS.register + " " + typeof seams.forceFullCheckForTests;',
  'out.constants = { chunk: m.KEPT_HISTORY_CHUNK_BYTES, min: m.KEPT_HISTORY_MIN_BYTES, first: m.KEPT_HISTORY_FIRST_TRIAL_MIB };',
  'out.wanted = { small: m.keptHistoryWanted(512), large: m.keptHistoryWanted(2 * 1024 * 1024) };',
  'const k = new m.KeptHistory(); out.prepared512 = k.prepare(512); k.giveUp();',
  'out.view = typeof seams.keptHistoryAccountForTests === "function" ? seams.keptHistoryAccountForTests() : null;',
  'process.stdout.write(JSON.stringify(out));',
  'process.exit(0);',
].join("\n");
function runBuilt(testCondition) {
  const env = { ...process.env, IRONTRELLIS_TEST_KEPT_HISTORY: "512:0:67108864", IRONTRELLIS_KEPT_HISTORY_MIB: "128" };
  delete env.NODE_TEST_CONTEXT;
  env.NODE_OPTIONS = (env.NODE_OPTIONS ?? "").split(/\s+/).filter((o) => o !== "" && o !== "--conditions=irontrellis-test").join(" ");
  const args = [...(testCondition ? ["--conditions=irontrellis-test"] : []), "--input-type=module", "-e", PROGRAM];
  const r = spawnSync(process.execPath, args, { cwd: CORE, env, encoding: "utf8", timeout: 120_000 });
  assert.equal(r.status, 0, (r.stdout ?? "") + (r.stderr ?? ""));
  return JSON.parse(r.stdout);
}

test("item 13 compare CT18: in the built package the test settings are inert (no hook registered, the test environment setting ignored, the product sizes hold)", () => {
  assert.ok(existsSync(join(DIST, "kept-history.js")), "the package is built (pnpm -r build): a missing build is not a pass");
  const built = runBuilt(false);
  assert.match(built.resolved, /\/dist\/seams-inert\.js$/, "#test-seams is the inert module");
  assert.deepEqual(built.hooks, [], "no test hook is registered: no test setting can be set");
  assert.deepEqual(built.counters, [], "no store counter seam");
  assert.deepEqual(built.exported, [], "neither module exports a test function");
  assert.equal(built.forced, "undefined undefined", "nothing to register a hook with, and the forced full check is not reachable");
  assert.deepEqual(built.constants, { chunk: 1024 * 1024, min: 1024 * 1024, first: 128 });
  assert.deepEqual(built.wanted, { small: false, large: true }, "IRONTRELLIS_TEST_KEPT_HISTORY=512:0:... changes nothing: the 1 MiB minimum holds; the real setting (128) keeps");
  assert.equal(built.prepared512, false, "a 512-byte history is never kept in the published build");
  assert.equal(built.view, null, "the test view is not reachable");
  for (const name of ["kept-history.js", "store.js"]) assert.doesNotMatch(readFileSync(join(DIST, name), "utf8"), /IRONTRELLIS_TEST_KEPT_HISTORY/, name + " never reads the test setting");
  // Every test variable is set only inside the registered test functions (and at its declaration).
  const text = readFileSync(join(DIST, "kept-history.js"), "utf8");
  const start = text.indexOf("static {"), setter = text.slice(start, text.indexOf("keptHistoryAccountForTests", start));
  assert.ok(start > 0 && setter.length > 100, "the test setter was found in the built module");
  const outside = text.replace(setter, "");
  for (const name of ["tests", "backings"]) {
    const assignments = [...outside.matchAll(new RegExp("(^|[^.\\w#])(?<!let )" + name + "\\s*=(?!=)", "gm"))].length;
    assert.equal(assignments, 0, name + " is assigned only inside the test setter (and at its declaration)");
  }
});

test("item 13 compare CT18: the contrast: the same built package under the test condition registers the hooks, and the test setting takes effect", () => {
  assert.ok(existsSync(join(DIST, "kept-history.js")), "the package is built");
  const seamed = runBuilt(true);
  assert.match(seamed.resolved, /\/test\/support\/seams-live\.mjs$/);
  assert.deepEqual(seamed.hooks, ["register"]);
  assert.equal(seamed.forced, "function function");
  assert.deepEqual(seamed.wanted, { small: true, large: true }, "there, the 512-byte chunk and no minimum apply");
  assert.equal(seamed.prepared512, true);
  assert.ok(seamed.view !== null && seamed.view.made === true, JSON.stringify(seamed.view));
});
