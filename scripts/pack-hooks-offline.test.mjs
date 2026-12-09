// node --test scripts/pack-hooks-offline.test.mjs   (needs `pnpm install` first, like pack-hooks.test.mjs)
//
// MR-212 (M6): pack-hooks.test.mjs runs its pnpm probe and every pnpm call with COREPACK_ENABLE_NETWORK=0, whichever of the
// three ways it found pnpm (the running pnpm through npm_execpath, `pnpm` on PATH, or corepack's pnpm), so a corepack shim
// on PATH cannot download pnpm in the middle of a test. Each case runs that test file in a child process whose environment
// lacks the variable, with a stand-in pnpm (or corepack) that records the environment it was started with.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const PACK_TEST = join(ROOT, "scripts", "pack-hooks.test.mjs");
const SKIP = process.platform === "win32" ? "the stand-in pnpm is a POSIX shell script"
  : !existsSync(join(ROOT, "packages", "agent-shims", "node_modules")) ? "run pnpm install first (the pack tests skip without it)" : false;

/** A stand-in that appends "<name> TAB <COREPACK_ENABLE_NETWORK or unset> TAB <arguments>" to the log, answers --version, and fails anything else. */
const shim = (name) => `#!/bin/sh
printf '%s\\t%s\\t%s\\n' '${name}' "\${COREPACK_ENABLE_NETWORK-unset}" "$*" >> "$PACK_HOOKS_ENV_LOG"
case "$*" in *--version*) echo 11.19.0; exit 0;; esac
echo 'stand-in ${name}: not a real pnpm' >&2
exit 1
`;
const jsShim = `const { appendFileSync } = require("node:fs");
appendFileSync(process.env.PACK_HOOKS_ENV_LOG, ["npm_execpath", process.env.COREPACK_ENABLE_NETWORK ?? "unset", process.argv.slice(2).join(" ")].join("\\t") + "\\n");
if (process.argv.includes("--version")) { console.log("11.19.0"); process.exit(0); }
console.error("stand-in pnpm: not a real pnpm"); process.exit(1);
`;

function runPackTest(found) {
  const dir = mkdtempSync(join(tmpdir(), "pack-hooks-offline-"));
  try {
    const log = join(dir, "calls.tsv"), bin = join(dir, "bin");
    writeFileSync(log, "");
    mkdirSync(bin);
    const tmp = join(dir, "tmp");
    mkdirSync(tmp);
    const env = { ...process.env, PATH: bin, PACK_RUNS: "1", PACK_HOOKS_ENV_LOG: log, TMPDIR: tmp, TMP: tmp, TEMP: tmp };
    for (const key of ["COREPACK_ENABLE_NETWORK", "npm_execpath", "NODE_TEST_CONTEXT"]) delete env[key];
    if (found === "PATH") writeFileSync(join(bin, "pnpm"), shim("pnpm"), { mode: 0o755 });
    if (found === "corepack") writeFileSync(join(bin, "corepack"), shim("corepack"), { mode: 0o755 });
    if (found === "npm_execpath") { const js = join(dir, "pnpm-standin.cjs"); writeFileSync(js, jsShim); env.npm_execpath = js; }
    const child = spawnSync(process.execPath, [PACK_TEST], { cwd: ROOT, env, encoding: "utf8", timeout: 120_000 });
    assert.equal(child.error, undefined, String(child.error));
    return readFileSync(log, "utf8").split("\n").filter((line) => line !== "").map((line) => { const [who, network, args] = line.split("\t"); return { who, network, args }; });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

for (const [found, who, probe] of [["PATH", "pnpm", true], ["corepack", "corepack", false], ["npm_execpath", "npm_execpath", false]]) {
  test(`M6: with pnpm found through ${found}, the probe and every pnpm call of pack-hooks.test.mjs run with COREPACK_ENABLE_NETWORK=0`, { skip: SKIP, timeout: 180_000 }, () => {
    const calls = runPackTest(found);
    assert.ok(calls.some((c) => c.who === who && c.args.split(" ").includes("pack")), `the pack test ran pnpm pack through ${found}: ${JSON.stringify(calls)}`);
    if (probe) assert.ok(calls.some((c) => c.args === "--version"), `the PATH probe ran: ${JSON.stringify(calls)}`);
    assert.deepEqual(calls.filter((c) => c.network !== "0").map((c) => `${c.who} ${c.args}: COREPACK_ENABLE_NETWORK=${c.network}`), [],
      "every pnpm call, the probe included, must run with COREPACK_ENABLE_NETWORK=0");
  });
}
