// Each fixture starts with one stationary FIFO and no writer. Bound the reader
// in a child so a blocking open fails the row instead of hanging the suite.
import test from "node:test";
import assert from "node:assert/strict";
import { constants, copyFileSync, mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { spawnSyncBounded } from "./support/bounded-child.mjs";
import { tracked } from "./support/tmp.mjs";

const skip = process.platform === "win32" && "requires POSIX mkfifo";
for (const target of ["workspace", "hooks", "cli"]) {
  test("doctor's local Hooks check returns without waiting on a FIFO at " + target + "/package.json", { skip }, () => {
    const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-hook-load-"))));
    const workspace = target === "workspace";
    const cli = workspace ? join(root, "packages/cli") : join(root, "node_modules/irontrellis");
    const hooks = workspace ? join(root, "packages/hooks") : join(root, "node_modules/@ramex-labs/irontrellis-hooks");
    mkdirSync(join(cli, "dist"), { recursive: true });
    mkdirSync(hooks, { recursive: true });
    // An explicit module extension keeps Node's own format lookup out of
    // the manifest under test. Exercise the built reader in its normal layout.
    const entry = join(cli, "dist/hook-load.mjs");
    copyFileSync(new URL("../dist/hook-load.js", import.meta.url), entry, constants.COPYFILE_EXCL);
    const fifo = join({ workspace: root, hooks, cli }[target], "package.json");
    const made = spawnSyncBounded("mkfifo", ["-m", "600", fifo], { timeout: 5_000, encoding: "utf8" });
    assert.ifError(made.error);
    assert.equal(made.status, 0, made.stderr);
    if (target !== "cli") writeFileSync(join(cli, "package.json"), JSON.stringify({ name: "irontrellis", version: "1" }), { flag: "wx" });
    if (target !== "hooks") writeFileSync(join(hooks, "package.json"), JSON.stringify({ name: "@ramex-labs/irontrellis-hooks", version: "1" }), { flag: "wx" });

    const child = spawnSyncBounded(process.execPath, [
      "--input-type=module", "--eval",
      'const { checkHookLoad } = await import(process.argv[1]); ' +
      'const result = checkHookLoad([process.argv[2]]); ' +
      'console.log(result === undefined ? "absent" : JSON.stringify(result));',
      pathToFileURL(entry).href, join(root, "elsewhere"),
    ], { encoding: "utf8", timeout: 10_000 });
    assert.ifError(child.error);
    assert.equal(child.status, 0, child.stderr);
    if (workspace) assert.equal(child.stdout.trim(), "absent");
    else assert.deepEqual(JSON.parse(child.stdout), { root: hooks, result: "unverified" });
  });
}

// Controls: with regular manifests the same reader accepts both packages. The
// check then goes on to the Hooks program folder, which these fixtures leave out.
for (const layout of ["workspace", "node_modules"]) {
  test("doctor's local Hooks check accepts regular manifests in a " + layout + " layout", () => {
    const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-hook-load-"))));
    const workspace = layout === "workspace";
    const cli = workspace ? join(root, "packages/cli") : join(root, "node_modules/irontrellis");
    const hooks = workspace ? join(root, "packages/hooks") : join(root, "node_modules/@ramex-labs/irontrellis-hooks");
    mkdirSync(join(cli, "dist"), { recursive: true });
    mkdirSync(hooks, { recursive: true });
    const entry = join(cli, "dist/hook-load.mjs");
    copyFileSync(new URL("../dist/hook-load.js", import.meta.url), entry, constants.COPYFILE_EXCL);
    if (workspace) writeFileSync(join(root, "package.json"), JSON.stringify({ private: true, name: "irontrellis-workspace" }), { flag: "wx" });
    writeFileSync(join(cli, "package.json"), JSON.stringify({ name: "irontrellis", version: "1" }), { flag: "wx" });
    writeFileSync(join(hooks, "package.json"), JSON.stringify({ name: "@ramex-labs/irontrellis-hooks", version: "1" }), { flag: "wx" });
    const child = spawnSyncBounded(process.execPath, [
      "--input-type=module", "--eval",
      'const { checkHookLoad } = await import(process.argv[1]); ' +
      'console.log(JSON.stringify(checkHookLoad([process.argv[2]])));',
      pathToFileURL(entry).href, join(root, "elsewhere"),
    ], { encoding: "utf8", timeout: 10_000 });
    assert.ifError(child.error);
    assert.equal(child.status, 0, child.stderr);
    assert.deepEqual(JSON.parse(child.stdout), { root: hooks, result: "failed", file: "bin/", cause: "ENOENT" });
  });
}
