// scripts/test-runner-only.mjs and scripts/check-test-runner-guard.mjs: a package's test file that is started without the package's
// runner stops before its first test and writes nothing into the caller's own IronTrellis home.
//   node --test scripts/test-runner-only.test.mjs        (after pnpm install and pnpm -r build)
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const GUARD = pathToFileURL(join(ROOT, "scripts", "test-runner-only.mjs")).href;
const CHECK = join(ROOT, "scripts", "check-test-runner-guard.mjs");
const REFUSED = /TEST_RUNNER_REQUIRED: (\S+) was not started by its package's test runner, so none of its tests ran\. On its own it could write into your ~\/\.irontrellis\. Instead, ([^\n]*)/;

/** A scratch home for one row: HOME and USERPROFILE point there, and no variable of a runner or of IronTrellis is passed on. */
function withHome(body) {
  const home = mkdtempSync(join(tmpdir(), "itro-"));
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^(?:IRONTRELLIS_|NODE_TEST_CONTEXT$|NODE_OPTIONS$)/i.test(k)));
  Object.assign(env, { HOME: home, USERPROFILE: home });
  try { return body(home, (args, cwd = ROOT, more = {}) => { const r = spawnSync(process.execPath, args, { cwd, env: { ...env, ...more }, encoding: "utf8", timeout: 120_000 }); return { status: r.status, text: r.stdout + r.stderr }; }); }
  finally { rmSync(home, { recursive: true, force: true }); }
}

// args-boundary.test.mjs is one of the 33 CLI files that wrote into the caller's home; wire.test.mjs' package uses the other runner.
for (const [title, before, file, command] of [
  ["node --test", ["--test", "--experimental-strip-types"], "cli/test/args-boundary.test.mjs", "node ../../scripts/with-test-seams.mjs --test --experimental-strip-types test/args-boundary.test.mjs"],
  ["node", ["--experimental-strip-types"], "cli/test/args-boundary.test.mjs", "node ../../scripts/with-test-seams.mjs --test --experimental-strip-types test/args-boundary.test.mjs"],
  ["node --test", ["--test", "--experimental-strip-types"], "mcp-evidence/test/wire.test.mjs", "node ../../scripts/with-tmp-guard.mjs --test --experimental-strip-types test/wire.test.mjs"],
]) {
  test("started by hand with " + title + ": packages/" + file + " stops before its first test, names the command to use, and leaves the caller's home empty", () => withHome((home, run) => {
    const r = run([...before, join(ROOT, "packages", ...file.split("/"))]);
    const said = REFUSED.exec(r.text);
    assert.ok(said !== null, "the reason is given: " + r.text);
    assert.notEqual(r.status, 0, "the run failed");
    assert.equal(said[1], file.split("/").at(-1));
    assert.equal(said[2].trimEnd(), "in packages/" + file.split("/")[0] + " run: " + command);
    assert.deepEqual(readdirSync(home), [], "nothing was written into the home");
  }));
}

test("a file in one process with the runner (--test-isolation=none) is stopped too; a child that is not a test file, and a file under either runner, are not", () => withHome((home, run) => {
  const dir = join(home, "work"), file = join(dir, "t.test.mjs"), child = join(dir, "child.mjs");
  mkdirSync(dir);
  writeFileSync(file, "import " + JSON.stringify(GUARD) + "; import test from 'node:test';\ntest('ran', () => { console.log('THE-TEST-RAN'); });\n");
  writeFileSync(child, "import " + JSON.stringify(GUARD) + "; console.log('THE-CHILD-RAN');\n");
  const flag = ["--test-isolation=none", "--experimental-test-isolation=none"].find((f) => run([f, "-e", "0"]).status === 0);
  assert.ok(flag !== undefined, "guard: this Node has the option");
  for (const args of [["--test", flag, file], ["--test", file], [file]]) {
    const r = run(args);
    assert.match(r.text, REFUSED, args.join(" "));
    assert.doesNotMatch(r.text, /THE-TEST-RAN/, args.join(" "));
    assert.notEqual(r.status, 0, args.join(" "));
  }
  const plain = run([child]);
  assert.deepEqual([plain.status, plain.text.trim()], [0, "THE-CHILD-RAN"], "a child with an environment of its own");
  for (const runner of ["with-tmp-guard.mjs", "with-test-seams.mjs"]) {
    const r = run([join(ROOT, "scripts", runner), "--test", file], dir);
    assert.equal(r.status, 0, runner + ": " + r.text);
    assert.match(r.text, /THE-TEST-RAN/, runner);
  }
  assert.equal(existsSync(join(home, ".irontrellis")), false);
}));

test("every test file of the packages has the guard", () => {
  const r = spawnSync(process.execPath, [CHECK], { encoding: "utf8", timeout: 120_000 });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const count = Number(/^check-test-runner-guard: (\d+) test files, 0 without the guard$/m.exec(r.stdout)?.[1]);
  assert.ok(count > 900, "guard: the packages' files were read: " + r.stdout);
});

test("control: a file without the guard is named, an import inside a string or import() does not count, and --write adds it without moving a line", () => withHome((home) => {
  const root = join(home, "tree"), dir = join(root, "packages", "a", "test");
  mkdirSync(join(dir, "support"), { recursive: true });
  mkdirSync(join(root, "scripts"));
  writeFileSync(join(root, "scripts", "test-runner-only.mjs"), "");
  writeFileSync(join(dir, "support", "tmp.mjs"), 'import "../../../../scripts/test-runner-only.mjs";\n');
  writeFileSync(join(dir, "good.test.mjs"), 'import test from "node:test";\nimport "./support/tmp.mjs";\n');
  const bare = '#!/usr/bin/env node\n// words\nimport test from "node:test";\ntest("x", () => {});\n';
  writeFileSync(join(dir, "bare.test.mjs"), bare);
  writeFileSync(join(dir, "text.test.mjs"), 'import test from "node:test";\nconst child = `\nimport "./support/tmp.mjs";\n`;\n');
  writeFileSync(join(dir, "late.test.mjs"), 'import test from "node:test";\nawait import("./support/tmp.mjs");\n');
  const check = (...more) => spawnSync(process.execPath, [CHECK, "--root=" + root, ...more], { encoding: "utf8", timeout: 120_000 });
  const before = check();
  assert.equal(before.status, 1);
  assert.deepEqual([...before.stderr.matchAll(/^FAIL (\S+) does not import /gm)].map((m) => m[1]), ["bare", "late", "text"].map((n) => "packages/a/test/" + n + ".test.mjs"));
  const write = check("--write");
  assert.equal(write.status, 0, write.stdout + write.stderr);
  assert.equal(readFileSync(join(dir, "bare.test.mjs"), "utf8"), bare.replace('import test', 'import "../../../scripts/test-runner-only.mjs"; import test'));
  assert.equal(check().status, 0);
}));
