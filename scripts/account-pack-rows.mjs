// The checkout suite supplies its ordinary npm tarball. Build a separate
// release archive in a fresh directory for the account bootstrap assertion.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const hook = fileURLToPath(new URL("./pack-hooks.cjs", import.meta.url));
const pin = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")).packageManager;

function temporary(t) {
  const work = mkdtempSync(join(tmpdir(), "hooks-release-"));
  t.after(() => rmSync(work, { recursive: true, force: true }));
  return work;
}

function pack(dir, out, env) {
  const options = { cwd: dir, env, encoding: "utf8", timeout: 60000 };
  const file = env.npm_execpath;
  const [cmd, prefix] = file && /pnpm/i.test(file) ? [process.execPath, [file]]
    : spawnSync("pnpm", ["--version"], options).status === 0 ? ["pnpm", []] : ["corepack", ["pnpm"]];
  assert.equal(execFileSync(cmd, [...prefix, "--version"], options).trim(), pin.split("@")[1]);
  const result = spawnSync(cmd, [...prefix, "pack", "--config.pnpmfile=" + hook, "--pack-destination", out], options);
  assert.ifError(result.error);
  assert.equal(result.signal, null);
  return result;
}

export function registerAccountPackRows(dir, checkout, env) {
  const childEnv = { ...env, NODE_DISABLE_COMPILE_CACHE: "1", COREPACK_ENABLE_NETWORK: "0", npm_config_offline: "true" };
  delete childEnv.NODE_TEST_CONTEXT;
  const helper = join(dir, "test/support/account-start-pack.mjs");
  test("the packed account bootstrap is restricted to the OS account", t => {
    const out = temporary(t);
    const result = pack(dir, out, childEnv);
    assert.equal(result.status, 0, result.stderr + result.stdout);
    const names = readdirSync(out);
    assert.equal(names.length, 1);
    assert.match(names[0], /\.tgz$/);
    execFileSync(process.execPath, [helper, join(out, names[0])], { env: childEnv, timeout: 30000 });
  });
  test("the release account check rejects the plain npm checkout map", () => {
    const result = spawnSync(process.execPath, [helper, checkout], { env: childEnv, timeout: 30000, encoding: "utf8" });
    assert.ifError(result.error);
    assert.equal(result.signal, null);
    assert.equal(result.status, 1);
    assert.match(result.stdout + result.stderr, /checkout test mapping in release archive/);
  });
  test("the release pack hook refuses an unsupported types mapping without producing an archive", t => {
    const work = temporary(t), out = join(work, "archives");
    mkdirSync(out);
    const fixture = {
      name: "test-map-input", version: "1.0.0", packageManager: pin,
      imports: { "#test-seams": { types: "./custom.d.ts", "irontrellis-test": "./test/support/seams-live.mjs", default: "./dist/seams-inert.js" } },
    };
    writeFileSync(join(work, "package.json"), JSON.stringify(fixture), { flag: "wx" });
    const result = pack(work, out, childEnv);
    assert.notEqual(result.status, 0);
    assert.match(result.stdout + result.stderr, /Unexpected checkout test import in test-map-input/);
    assert.deepEqual(readdirSync(out), []);
  });
}
