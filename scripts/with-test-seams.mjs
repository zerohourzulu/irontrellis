#!/usr/bin/env node
/**
 * TEST-SEAMS-01: runs `node <args>` with `--conditions=irontrellis-test` added to NODE_OPTIONS, so the process and every
 * child it starts (test files, crash workers, spawned CLIs) resolve `#test-seams` to the live, test-only module. Used by
 * the package test scripts; works the same on POSIX and Windows (no shell syntax).
 *   node scripts/with-test-seams.mjs --test --experimental-strip-types "test/**\/*.test.mjs"
 * A test run (`--test`) goes through with-tmp-guard.mjs: the tests get a fresh temp folder and the run fails if they leave
 * anything in it. Other runs (generators, benchmarks, fuzzing) are started directly, as before.
 */
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const FLAG = "--conditions=irontrellis-test";
const options = (process.env.NODE_OPTIONS ?? "").split(/\s+/).filter((o) => o !== "");
const env = { ...process.env, NODE_OPTIONS: (options.includes(FLAG) ? options : [...options, FLAG]).join(" ") };
const args = process.argv.slice(2);
const GUARD = fileURLToPath(new URL("./with-tmp-guard.mjs", import.meta.url));
const child = spawn(process.execPath, args.includes("--test") ? [GUARD, ...args] : args, { stdio: "inherit", env });
for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, () => child.kill(signal));
child.on("exit", (code, signal) => {
  if (signal !== null) { process.removeAllListeners(signal); process.kill(process.pid, signal); return; }
  process.exit(code ?? 1);
});
