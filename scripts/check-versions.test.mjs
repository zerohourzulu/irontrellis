// check-versions on a copy of this repository's manifests: the MCP Registry description rule (at most 100 characters, as the
// registry counts them; mcp-publisher 1.8.1 refused 176 and 147 before the 1.0.0-rc.2 publish). Run:
//   node --test scripts/check-versions.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const COPIED = ["scripts/check-versions.mjs", "scripts/hooks-release.mjs", "scripts/hook-host-writer.mjs",
  ".claude-plugin/marketplace.json", "plugins/irontrellis/.claude-plugin/plugin.json",
  "plugins/irontrellis/scripts/launch.sh", "plugins/irontrellis/hooks/hooks.json", "packages/hooks/src/guard-account-reader.ts",
  "packages/hooks/bin/irontrellis-hook.mjs", "packages/hooks/bin/irontrellis-hook-client.mjs",
  "package.json", "CHANGELOG.md", "python/pyproject.toml", "python/src/irontrellis/__init__.py",
  "packages/hooks/contrib/guard-launch.h", "packages/hooks/bin/irontrellis-hook-c-v2.mjs"];

/** The files check-versions reads, copied into a scratch tree. */
const copyTree = (t) => {
  const dir = mkdtempSync(join(tmpdir(), "irontrellis-check-versions-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const copy = (relative) => {
    if (!existsSync(join(ROOT, relative))) return;
    mkdirSync(dirname(join(dir, relative)), { recursive: true });
    copyFileSync(join(ROOT, relative), join(dir, relative));
  };
  COPIED.forEach(copy);
  for (const entry of readdirSync(join(ROOT, "packages"), { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    for (const name of ["package.json", "server.json", "README.md", "LICENSE", "NOTICE"]) copy(`packages/${entry.name}/${name}`);
  }
  return dir;
};
const check = (dir) => spawnSync(process.execPath, [join(dir, "scripts/check-versions.mjs")], { cwd: dir, encoding: "utf8" });
const serverFiles = (dir) => readdirSync(join(dir, "packages")).map((name) => `packages/${name}/server.json`).filter((path) => existsSync(join(dir, path)));

test("an MCP Registry description over 100 characters, or none, is refused; exactly 100 passes", (t) => {
  const dir = copyTree(t);
  const control = check(dir);
  assert.equal(control.status, 0, `the copied tree passes as the repository does: ${control.stdout}${control.stderr}`);
  const [first] = serverFiles(dir);
  assert.ok(first !== undefined, "the repository has an MCP Registry entry");
  const path = join(dir, first), original = JSON.parse(readFileSync(path, "utf8"));
  const withDescription = (description) => writeFileSync(path, `${JSON.stringify({ ...original, description }, null, 2)}\n`);

  withDescription("é".repeat(101)); // 101 characters, 202 bytes: counted in characters
  const long = check(dir);
  assert.equal(long.status, 1, `a 101-character description is refused: ${long.stdout}`);
  assert.match(long.stdout + long.stderr, new RegExp(`${first.replace(/[.]/g, "\\.")}: description is 101 characters; the MCP Registry allows at most 100`));

  withDescription("é".repeat(100));
  assert.equal(check(dir).status, 0, "exactly 100 characters passes, though it is 200 bytes");

  const { description: _omitted, ...without } = original;
  writeFileSync(path, `${JSON.stringify(without, null, 2)}\n`);
  const missing = check(dir);
  assert.equal(missing.status, 1, "a missing description is refused");
  assert.match(missing.stdout + missing.stderr, /server\.json: description is missing/);
});
