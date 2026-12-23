// Run from the verifier against a consumer installation of the release archives.
// The probe resolves packages from that project, including on Windows.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { resolve } from "node:path";

assert.equal(process.argv.length, 3, "supply the installed project directory");
const project = resolve(process.argv[2]);
const condition = "--conditions=irontrellis-test";
const probe = `
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
const flags = process.execArgv.filter(arg => arg === "--conditions=irontrellis-test");
const require = createRequire(import.meta.url);
const packages = ["@ramex-labs/irontrellis", "irontrellis", "@ramex-labs/irontrellis-hooks",
  "@ramex-labs/irontrellis-mcp-gateway", "@ramex-labs/irontrellis-anchor-outbox"];
const result = [];
for (const name of packages) {
  const api = await import(name);
  const root = dirname(require.resolve(name + "/package.json"));
  // An ESM probe started in the installed package sees its private imports
  // map, unlike an import by filename from the consumer directory.
  const scoped = spawnSync(process.execPath, [...flags, "--input-type=module", "-e",
    'import * as live from "#test-seams"; import * as inert from "./dist/seams-inert.js";' +
    'import assert from "node:assert/strict"; assert.equal(live, inert); assert.equal(live.SEAMS_LIVE, false);' +
    'console.log(import.meta.resolve("#test-seams"));'], { cwd: root, encoding: "utf8", timeout: 10000 });
  assert.ifError(scoped.error);
  assert.equal(scoped.signal, null);
  assert.equal(scoped.status, 0, name + " " + scoped.stderr);
  const expected = pathToFileURL(join(root, "dist/seams-inert.js")).href;
  assert.equal(scoped.stdout.trim(), expected, name);
  const inert = await import(expected);
  if (name === "@ramex-labs/irontrellis-hooks") {
    const version = JSON.parse(readFileSync(join(root, "package.json"), "utf8")).version;
    const client = spawnSync(process.execPath, [...flags, "bin/irontrellis-hook-client.mjs", "version"],
      { cwd: root, encoding: "utf8", timeout: 10000 });
    assert.ifError(client.error);
    assert.equal(client.signal, null);
    assert.equal(client.status, 0, client.stderr);
    assert.equal(client.stdout, version + "\\n");
    assert.equal(client.stderr, "");
  }
  assert.equal(inert.SEAMS_LIVE, false, name);
  for (const [key, value] of Object.entries(inert)) {
    if (key !== "SEAMS_LIVE" && value !== undefined)
      assert.ok(value !== null && typeof value === "object" && Object.isFrozen(value) && Reflect.ownKeys(value).length === 0, name + "/" + key);
  }
  result.push([name, Object.keys(api), Object.keys(inert)]);
}
for (const name of ["@ramex-labs/irontrellis/test-seams", "@ramex-labs/irontrellis/internal-format1"]) {
  await assert.rejects(import(name), { code: "ERR_PACKAGE_PATH_NOT_EXPORTED" });
}
console.log(JSON.stringify(result));
`;
function check(mode) {
  const env = { ...process.env };
  for (const key of Object.keys(env)) if (key.toUpperCase() === "NODE_OPTIONS") delete env[key];
  if (mode === "options") env.NODE_OPTIONS = condition;
  const args = [...(mode === "flag" ? [condition] : []), "--input-type=module", "-e", probe];
  const r = spawnSync(process.execPath, args, { cwd: project, env, timeout: 30000, windowsHide: true });
  assert.ifError(r.error);
  assert.equal(r.signal, null);
  assert.equal(r.status, 0, mode + " " + r.stderr.toString());
  assert.equal(JSON.parse(r.stdout.toString()).length, 5);
  return [r.stdout, r.stderr];
}
const plain = check("plain");
for (const mode of ["flag", "options"]) assert.deepEqual(check(mode), plain, mode);
console.log("Five installed packages agree in all three modes. Both test-only exports refused in every mode.");
