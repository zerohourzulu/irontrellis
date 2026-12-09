// node --test scripts/pack-hooks.test.mjs   (the pack test needs `pnpm install` and `pnpm -r build` first)
//
// 1. restoreDependencyOrder puts shuffled dependency maps in the fixed order.
// 2. With --config.pnpmfile=scripts/pack-hooks.cjs, repeated `pnpm pack` of the packages with two workspace dependencies
//    gives one tarball (one sha256), with plain dependencies first and workspace ones after, each in source order.
// 3. compare-pack's compareTarballs tells "package.json key order only" apart from a byte difference.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { gunzipSync, gzipSync } from "node:zlib";
import { compareTarballs, readTar } from "./compare-pack.mjs";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const HOOKS = join(ROOT, "scripts", "pack-hooks.cjs");
const { restoreDependencyOrder } = createRequire(import.meta.url)(HOOKS);
const RUNS = Number(process.env.PACK_RUNS ?? 10);
const PACKAGES = ["agent-shims", "anchor-outbox", "mcp-gateway", "remote"];
// MR-196: the pnpm this repo pins (package.json packageManager). It is the running pnpm when the test is started
// through it (npm_execpath), else pnpm on PATH, else corepack's pnpm, which reads the pin. A harness that has
// pnpm only through corepack ran the packs and got ENOENT before.
// MR-212 (M6): the probe and every pnpm call run with COREPACK_ENABLE_NETWORK=0, whichever way pnpm was found. After
// `corepack enable`, `pnpm` on PATH is corepack's own shim, which would otherwise download an uncached pnpm in the middle
// of a test (gate machines run offline). A real pnpm ignores the variable.
const OFFLINE_ENV = { ...process.env, COREPACK_ENABLE_NETWORK: "0" };
const onPath = (command) => !spawnSync(command, ["--version"], { stdio: "ignore", shell: process.platform === "win32", env: OFFLINE_ENV }).error;
const execPath = process.env.npm_execpath;
const PNPM = execPath && /pnpm/i.test(execPath) ? [process.execPath, [execPath]]
  : onPath("pnpm") ? ["pnpm", []]
  : ["corepack", ["pnpm"]];
// Corepack must not fetch pnpm in the middle of a test (gate machines run offline): COREPACK_ENABLE_NETWORK=0 (above), and
// through the explicit corepack fallback a pnpm it has not cached fails with a plain message naming what is missing.
const viaCorepack = PNPM[0] === "corepack";
const PIN = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")).packageManager;
const pnpm = (args, options) => {
  try {
    return execFileSync(PNPM[0], [...PNPM[1], ...args], { ...options, shell: process.platform === "win32" && PNPM[0] !== process.execPath,
      env: { ...OFFLINE_ENV, ...(options?.env ?? {}), COREPACK_ENABLE_NETWORK: "0" } });
  } catch (error) {
    if (viaCorepack && /network|download|ENOTFOUND|EAI_AGAIN|COREPACK/i.test(String(error.stderr ?? "") + String(error.message))) {
      throw new Error(`${PIN} is not available offline: pnpm is not on PATH and corepack has not cached it. Run "corepack prepare ${PIN} --activate" (or install pnpm) on this machine first.`);
    }
    throw error;
  }
};

test("restoreDependencyOrder: plain specs, then workspace specs, each in source order; unknown keys last", () => {
  const source = { dependencies: { w2: "workspace:*", w1: "workspace:*", b: "^1", a: "^2" }, peerDependencies: { z: "*", y: "*" } };
  // Any completion order pnpm may produce.
  const packed = { name: "x", dependencies: { a: "^2", w1: "1.0.0", b: "^1", w2: "1.0.0" }, peerDependencies: { y: "*", extra: "*", z: "*" } };
  const out = restoreDependencyOrder(packed, source);
  assert.deepEqual(Object.keys(out.dependencies), ["b", "a", "w2", "w1"]);
  assert.deepEqual(Object.keys(out.peerDependencies), ["z", "y", "extra"]);
  assert.deepEqual(out.dependencies, { b: "^1", a: "^2", w2: "1.0.0", w1: "1.0.0" });
});

for (const name of PACKAGES) {
  const dir = join(ROOT, "packages", name);
  test(`pnpm pack with the hook is deterministic for ${name} (${RUNS} packs)`, { skip: !existsSync(join(dir, "node_modules")) && "run pnpm install first" }, () => {
    const work = mkdtempSync(join(tmpdir(), `pack-hooks-${name}-`));
    try {
      const hashes = new Set();
      let manifest;
      for (let i = 0; i < RUNS; i++) {
        const dest = join(work, String(i));
        pnpm(["pack", `--config.pnpmfile=${HOOKS}`, "--pack-destination", dest], { cwd: dir, stdio: "pipe" });
        const tgz = readFileSync(join(dest, readdirSync(dest)[0]));
        hashes.add(createHash("sha256").update(tgz).digest("hex"));
        manifest = JSON.parse(readTar(gunzipSync(tgz)).find((e) => e.path === "package/package.json").data.toString("utf8"));
      }
      assert.equal(hashes.size, 1, `${RUNS} packs gave ${hashes.size} different tarballs`);
      const source = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
      for (const field of ["dependencies", "peerDependencies", "optionalDependencies", "devDependencies"]) {
        if (!source[field]) continue;
        const keys = Object.keys(source[field]);
        const isWorkspace = (key) => String(source[field][key]).startsWith("workspace:");
        assert.deepEqual(Object.keys(manifest[field]), [...keys.filter((k) => !isWorkspace(k)), ...keys.filter(isWorkspace)], field);
      }
      assert.ok(!JSON.stringify(manifest).includes("workspace:"), "workspace: specs are resolved");
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });
}

/** A minimal ustar writer for the compareTarballs test. */
function tgz(files) {
  const blocks = [];
  for (const [path, text] of files) {
    const data = Buffer.from(text);
    const header = Buffer.alloc(512);
    const put = (value, offset, length) => header.write(value, offset, length, "utf8");
    put(path, 0, 100); put("0000644\0", 100, 8); put("0000000\0", 108, 8); put("0000000\0", 116, 8);
    put(data.length.toString(8).padStart(11, "0") + "\0", 124, 12); put("00000000000\0", 136, 12);
    put("        ", 148, 8); put("0", 156, 1); put("ustar\0", 257, 6); put("00", 263, 2);
    put(header.reduce((sum, byte) => sum + byte, 0).toString(8).padStart(6, "0") + "\0 ", 148, 8);
    blocks.push(header, data, Buffer.alloc((512 - (data.length % 512)) % 512));
  }
  return gzipSync(Buffer.concat([...blocks, Buffer.alloc(1024)]));
}

test("compareTarballs: package.json key order only is a match; any other byte is a difference", () => {
  const pj = (deps) => JSON.stringify({ name: "x", dependencies: deps }, null, 2) + "\n";
  const a = tgz([["package/package.json", pj({ a: "1", b: "1" })], ["package/index.js", "x\n"]]);
  const reordered = tgz([["package/package.json", pj({ b: "1", a: "1" })], ["package/index.js", "x\n"]]);
  const r1 = compareTarballs(a, reordered);
  assert.deepEqual(r1.differences, []);
  assert.equal(r1.keyOrderOnly, true);
  assert.equal(compareTarballs(a, a).identicalTgz, true);

  const r2 = compareTarballs(a, tgz([["package/package.json", pj({ a: "1", b: "2" })], ["package/index.js", "y\n"]]));
  assert.ok(r2.differences.some((d) => d.includes("dependencies.b")));
  assert.ok(r2.differences.some((d) => d.startsWith("package/index.js: content differs; first difference at byte 0")));

  const r3 = compareTarballs(a, tgz([["package/package.json", JSON.stringify({ name: "x", dependencies: { a: "1", b: "1" } }) + "\n"], ["package/index.js", "x\n"]]));
  assert.ok(r3.differences.some((d) => d.includes("same JSON, different formatting")));
});
