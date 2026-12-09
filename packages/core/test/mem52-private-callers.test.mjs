// MR-308 (audit M1): the M10 private-caller inventory runs in the gate. The baseline must match its pinned sites and whole-tree hash,
// and each of the six controls must fail on its own check (a named-site change, or the tree hash for the computed reads). The
// pin moves with every source change under packages/ (docs included): the audit found it stale after a docs-only commit.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { fileURLToPath } from "node:url";

const DRIVER = fileURLToPath(new URL("./support/mem52-private-callers.mjs", import.meta.url));
const ROOT = fileURLToPath(new URL("../../../", import.meta.url));
// The inventory lists files with git: it runs where the tree is a git checkout (the gate's is; the Windows suite tree is a tar).
const inGit = spawnSync("git", ["rev-parse", "--is-inside-work-tree"], { cwd: ROOT, encoding: "utf8" }).stdout?.trim() === "true";
const needsGit = { skip: inGit ? false : "needs a git checkout (the M10 inventory lists files with git ls-files); the Linux gate tree is one" };
const run = (mode) => spawnSyncBounded(process.execPath, [DRIVER, ...(mode ? [mode] : [])], { encoding: "utf8" }, 120_000);

test("M10: the private-caller inventory matches its pins at this head", needsGit, () => {
  const r = run();
  assert.equal(r.status, 0, r.stderr + r.stdout);
  assert.match(r.stdout, /"sites":158/);
});
for (const [mode, expected] of [["--caller", /private caller inventory changed/], ["--raw", /private caller inventory changed/], ["--alias", /private caller inventory changed/],
  ["--gateway-caller", /private caller inventory changed/], ["--computed", /Core source changed outside the named-site comparison/], ["--gateway-computed", /Package source changed outside the named-site comparison/]]) {
  test(`M10: the ${mode} control fails on its own check`, needsGit, () => {
    const r = run(mode);
    assert.notEqual(r.status, 0, mode + " must fail");
    assert.match(r.stderr, expected, r.stderr.slice(-600));
  });
}
