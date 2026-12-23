// Run against the release archives after pnpm pack with scripts/pack-hooks.cjs.
// node scripts/check-release-seams.mjs <tarball-directory>
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { gunzipSync } from "node:zlib";
import { readTar } from "./compare-pack.mjs";

assert.equal(process.argv.length, 3, "supply the release tarball directory");
const archives = resolve(process.argv[2]);
const condition = "--conditions=irontrellis-test";
const probe = `
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import { resolve } from "node:path";
import * as seams from "#test-seams";
assert.equal(import.meta.resolve("#test-seams"), pathToFileURL(resolve("dist/seams-inert.js")).href);
assert.equal(seams.SEAMS_LIVE, false);
for (const [key, value] of Object.entries(seams)) {
  if (key === "SEAMS_LIVE" || value === undefined) continue;
  assert.ok(value !== null && typeof value === "object" && Object.isFrozen(value) && Reflect.ownKeys(value).length === 0, key);
}
if (process.argv[1] === "core") {
  for (const subpath of ["test-seams", "internal-format1"]) {
    await assert.rejects(import("@ramex-labs/irontrellis/" + subpath), { code: "ERR_PACKAGE_PATH_NOT_EXPORTED" });
  }
}
console.log(JSON.stringify(Object.keys(seams)));
`;

// Use an explicit environment in all three modes. The CLI cases require
// neither an installation nor a configured account.
function run(cwd, args, mode) {
  const env = { PATH: process.env.PATH, HOME: cwd, LC_ALL: "C" };
  if (process.platform === "win32") Object.assign(env, { SystemRoot: process.env.SystemRoot, USERPROFILE: cwd });
  if (mode === "options") env.NODE_OPTIONS = condition;
  const r = spawnSync(process.execPath, [...(mode === "flag" ? [condition] : []), ...args], {
    cwd, env, input: "", timeout: 15000, windowsHide: true,
  });
  assert.ifError(r.error);
  assert.equal(r.signal, null);
  return [r.status, r.stdout, r.stderr];
}

function unpack(pkg, root) {
  const { name, version } = JSON.parse(readFileSync(new URL("../packages/" + pkg + "/package.json", import.meta.url), "utf8"));
  const tarball = name.replace(/^@/, "").replace("/", "-") + "-" + version + ".tgz";
  const entries = readTar(gunzipSync(readFileSync(join(archives, tarball))));
  const paths = new Set();
  for (const { path, type, data } of entries) {
    assert.equal(type, "0", path);
    assert.match(path, /^package\/[\w./-]+$/);
    const parts = path.split("/").slice(1);
    assert.ok(parts.every(p => p !== "." && p !== ".." && p !== ""), path);
    assert.ok(!paths.has(path), path);
    paths.add(path);
    // The installer's production publisher is separate from the checkout helper.
    const installer = pkg === "hooks" && /^package\/dist\/guard-account-publish\.(?:js|js\.map|d\.ts)$/.test(path);
    if (!installer) assert.doesNotMatch(path, /^package\/(test|src)\/|seams-live|account-(preload|publish)|account-home\.mjs/);
    for (const marker of ["IRONTRELLIS_TEST_RUN", "createAccountHomeForTests", "bindAccountHomeForTests",
      "publishAccountForTests", "makeAccountHomeForChild", "step1-account-preload.mjs", "step1-account-publish.mjs"]) {
      assert.ok(!data.includes(marker), path + " contains " + marker);
    }
    const target = join(root, ...parts);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, data, { flag: "wx" });
  }
  const manifest = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
  assert.equal(manifest.name, name);
  assert.equal(manifest.version, version);
  assert.doesNotMatch(JSON.stringify(manifest), /irontrellis-test|seams-live|step1-account|test\/support/);
  assert.deepEqual(manifest.imports, { "#test-seams": { types: "./dist/seams-inert.d.ts", default: "./dist/seams-inert.js" } });
  assert.ok(paths.has("package/dist/seams-inert.d.ts"));
  for (const key of ["./test-seams", "./internal-format1"]) assert.ok(!Object.hasOwn(manifest.exports, key));
  return manifest;
}

test("all release archives omit checkout hooks, test exports, conditions and preloads", () => {
  const files = readdirSync(archives).filter(file => file.endsWith(".tgz"));
  const names = new Set();
  for (const file of files) {
    const entries = readTar(gunzipSync(readFileSync(join(archives, file))));
    const manifests = entries.filter(({ path }) => path === "package/package.json");
    assert.equal(manifests.length, 1, file);
    assert.equal(manifests[0].type, "0", file);
    const manifest = JSON.parse(manifests[0].data.toString("utf8"));
    assert.equal(file, manifest.name.replace(/^@/, "").replace("/", "-") + "-" + manifest.version + ".tgz");
    assert.ok(!names.has(manifest.name), file);
    names.add(manifest.name);
    for (const event of ["prepublishOnly", "prepack"]) assert.ok(!Object.hasOwn(manifest.scripts ?? {}, event), file);
    for (const key of ["./test-seams", "./internal-format1"]) assert.ok(!Object.hasOwn(manifest.exports ?? {}, key), file);
    assert.doesNotMatch(JSON.stringify(manifest), /irontrellis-test|seams-live|account-preload|test\/support|require-release-archive/);
    for (const { path, data } of entries) {
      assert.doesNotMatch(path, /^package\/(?:test|src)\/|seams-live|account-preload|require-release-archive/);
      assert.ok(!data.includes("step1-account-preload.mjs"), file + " / " + path);
    }
  }
  const expected = new Set();
  for (const entry of readdirSync(new URL("../packages/", import.meta.url), { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const pkg = JSON.parse(readFileSync(new URL("../packages/" + entry.name + "/package.json", import.meta.url), "utf8"));
    if (pkg.private !== true) expected.add(pkg.name);
  }
  assert.equal(expected.size, 11);
  assert.deepEqual(names, expected);
});

for (const pkg of ["core", "cli", "hooks", "mcp-gateway", "anchor-outbox"]) {
  test("release archive keeps only inert test bindings in all modes for " + pkg, t => {
    const root = mkdtempSync(join(tmpdir(), "release-seams-"));
    t.after(() => rmSync(root, { recursive: true, force: true }));
    const { version, dependencies } = unpack(pkg, root);
    if (pkg === "hooks") {
      const core = unpack("core", join(root, "node_modules", "@ramex-labs", "irontrellis"));
      assert.equal(core.version, dependencies["@ramex-labs/irontrellis"]);
    }
    const args = ["--input-type=module", "-e", probe, pkg];
    const plain = run(root, args, "plain");
    assert.equal(plain[0], 0, plain[2].toString());
    assert.equal(plain[2].length, 0);
    for (const mode of ["flag", "options"]) assert.deepEqual(run(root, args, mode), plain);
    if (pkg !== "hooks") return;
    const client = "bin/irontrellis-hook-client.mjs";
    const message = "IronTrellis could not verify this project's hook configuration. The call is refused. Upgrading means reinstalling. Run irontrellis-hook install in your own terminal.\n";
    for (const mode of ["plain", "flag", "options"]) {
      assert.deepEqual(run(root, [client, "version"], mode), [0, Buffer.from(version + "\n"), Buffer.alloc(0)]);
      assert.deepEqual(run(root, [client, "gemini", "PreToolUse"], mode), [2, Buffer.alloc(0), Buffer.from(message)]);
    }
  });
}
