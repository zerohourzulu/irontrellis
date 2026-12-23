// Run on the actual local release candidate after packing, on Linux or macOS.
// node packages/hooks/test/support/account-start-pack.mjs <hooks.tgz>
import assert from "node:assert/strict";
import { UNSEAMED_START_SKIP, plain, spawnSync } from "./spawn-guard.mjs";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir, userInfo } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";

test("unseamed hooks tarball excludes the live startup module and refuses an ordinary shell environment", async (t) => {
  assert.ok(process.platform === "darwin" || process.platform === "linux");
  assert.equal(process.argv.length, 3, "supply one locally built hooks tarball");
  const file = resolve(process.argv[2]);
  const dir = mkdtempSync(join(tmpdir(), "hooks-pack-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const names = plain.execFileSync("tar", ["-tzf", file], { encoding: "utf8" }).trimEnd().split("\n");
  const rows = plain.execFileSync("tar", ["-tvzf", file], { encoding: "utf8" }).trimEnd().split("\n");
  assert.equal(names.length, new Set(names).size);
  assert.equal(rows.length, names.length);
  assert.ok(rows.every(row => row.startsWith("-")), "only regular package files");
  for (const name of names) {
    assert.match(name, /^package\/[\w./-]+$/);
    assert.ok(name.split("/").every(part => part && part !== "." && part !== ".." && part !== "test"));
    assert.doesNotMatch(name, /seams-live/);
    assert.doesNotMatch(name, /step1-account/);
  }
  plain.execFileSync("tar", ["-xzf", file, "-C", dir]);
  const root = join(dir, "package");
  const manifest = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
  assert.equal(manifest.name, "@ramex-labs/irontrellis-hooks");
  assert.doesNotMatch(JSON.stringify(manifest), /irontrellis-test|seams-live|test\/support/, "checkout test mapping in release archive");
  assert.deepEqual(manifest.imports["#test-seams"], {
    types: "./dist/seams-inert.d.ts", default: "./dist/seams-inert.js",
  });
  for (const name of names) {
    const bytes = readFileSync(join(dir, name));
    for (const marker of ["IRONTRELLIS_TEST_RUN", "createAccountHomeForTests", "bindAccountHomeForTests",
      "publishAccountForTests", "makeAccountHomeForChild", "irontrellis-account-", "test/support/account-home.mjs",
      "step1-account-preload.mjs", "step1-account-publish.mjs", "step1-account.mjs",
      "No checkout account home is bound in this process."]) {
      assert.ok(!bytes.includes(marker), name + " includes " + marker);
    }
  }
  const inert = await import(pathToFileURL(join(root, "dist/seams-inert.js")).href);
  assert.equal(inert.SEAMS_LIVE, false);
  assert.ok(Object.hasOwn(inert, "ACCOUNT_START"));
  assert.equal(inert.ACCOUNT_START, undefined);
  // MR-586 addendum 18 (S1): this child loads the packed product WITHOUT the test condition and names the OS account's own home.
  // Off the disposable Linux account that is a person's real home: a named skipped subtest there, never computed or asserted.
  await t.test("the reader's location comes from the OS account alone, whatever HOME says", { skip: UNSEAMED_START_SKIP }, () => {
    // A normal consumer has a HOME. Only the OS account determines the
    // reader's path. Resolve the location without opening the account.
    const location = spawnSync(process.execPath, ["--input-type=module", "-e",
      'import { accountLocation } from "./dist/guard-account-reader.js"; console.log(JSON.stringify(accountLocation()));'], {
      cwd: root, env: { PATH: "/usr/bin:/bin", LC_ALL: "C", HOME: dir }, encoding: "utf8", timeout: 10000,
    });
    assert.ifError(location.error);
    assert.equal(location.status, 0, location.stderr);
    const actual = JSON.parse(location.stdout);
    assert.notEqual(dir, userInfo().homedir);
    assert.equal(actual.home, userInfo().homedir);
    assert.equal(actual.uid, process.getuid());
    assert.equal(actual.document, join(userInfo().homedir, ".irontrellis", "guard", "account.json"));
  });
  // A valid project entry still requires the exact launcher environment.
  const bin = join(root, "bin/irontrellis-hook.mjs");
  await t.test("a valid project entry still requires the exact launcher environment", { skip: UNSEAMED_START_SKIP }, () => { const result = spawnSync(process.execPath, [bin, "claude-code", "SessionStart", "--entry=1.project"], {
    env: { PATH: "/usr/bin:/bin", LC_ALL: "C", LANG: "C" }, encoding: "utf8", input: "", timeout: 10000,
  });
  assert.ifError(result.error);
  assert.equal(result.status, 1);
  assert.equal(result.stdout, "");
  assert.equal(result.stderr, "IronTrellis could not verify this project's hook configuration. The call is refused. Upgrading means reinstalling. Run irontrellis-hook install in your own terminal.\n"); });
});
