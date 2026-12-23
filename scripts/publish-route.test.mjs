import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

const root = fileURLToPath(new URL("../", import.meta.url));
const packages = join(root, "packages");
const guard = "node ../../scripts/require-release-archive.cjs";
const reason = "IronTrellis refuses directory publishing. Use a verified release archive.";

test("npm publish --dry-run refuses every checkout package before packing", t => {
  const tmp = mkdtempSync(join(tmpdir(), "it-publish-check-"));
  t.after(() => rmSync(tmp, { recursive: true, force: true }));
  const scripts = join(tmp, "scripts");
  mkdirSync(scripts);
  copyFileSync(join(root, "scripts/require-release-archive.cjs"), join(scripts, "require-release-archive.cjs"));
  const env = {
    PATH: dirname(process.execPath) + (process.platform === "win32" ? ";" : ":") + process.env.PATH,
    HOME: tmp, USERPROFILE: tmp, TMPDIR: tmp, TEMP: tmp, TMP: tmp, NODE_DISABLE_COMPILE_CACHE: "1",
    npm_config_cache: join(tmp, "cache"), npm_config_userconfig: join(tmp, "empty-user.npmrc"),
    npm_config_globalconfig: join(tmp, "empty-global.npmrc"), npm_config_update_notifier: "false",
    npm_config_offline: "true", npm_config_dry_run: "true", npm_config_registry: "https://registry.invalid/",
  };
  if (process.platform === "win32") Object.assign(env, { SystemRoot: process.env.SystemRoot, ComSpec: process.env.ComSpec });
  const checked = [];
  for (const entry of readdirSync(packages, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const file = join(packages, entry.name, "package.json");
    const manifest = JSON.parse(readFileSync(file, "utf8"));
    if (manifest.private === true) continue;
    assert.equal(manifest.scripts.prepublishOnly, guard, manifest.name);
    assert.equal(manifest.scripts.prepack, guard, manifest.name);
    const cwd = join(tmp, "packages", entry.name);
    mkdirSync(cwd, { recursive: true });
    copyFileSync(file, join(cwd, "package.json"));
    const run = spawnSync("npm", ["publish", "--dry-run", "--offline", "--foreground-scripts", "--ignore-scripts=false"], {
      cwd, env, encoding: "utf8", timeout: 30000, windowsHide: true, shell: process.platform === "win32",
    });
    assert.ifError(run.error);
    assert.equal(run.signal, null);
    assert.equal(run.status, 1, manifest.name);
    assert.ok(run.stderr.includes(reason), manifest.name + " must be refused by the release guard");
    assert.ok(run.stdout.includes("prepublishOnly"), manifest.name);
    checked.push(manifest.name);
  }
  assert.equal(new Set(checked).size, 11);
});

test("prepack distinguishes publishing from ordinary packing", () => {
  for (const [command, status] of [["pack", 0], ["publish", 1]]) {
    const result = spawnSync(process.execPath, [resolve(root, "scripts/require-release-archive.cjs")], {
      env: { npm_lifecycle_event: "prepack", npm_command: command, NODE_DISABLE_COMPILE_CACHE: "1" },
      encoding: "utf8", timeout: 10000, windowsHide: true,
    });
    assert.ifError(result.error);
    assert.equal(result.status, status);
    assert.equal(result.stderr.trim(), status === 1 ? reason : "");
  }
});
