#!/usr/bin/env node
/**
 * TEST-SEAMS-01: add the import condition and mark this test run for the checkout's test-only modules. Descendants
 * inherit both through the environment, including test files and spawned CLIs. The marker guards against accidental
 * use of the condition outside this runner. Anyone who controls the checkout can set it. Both POSIX and Windows use
 * the same runner without shell syntax.
 *   node scripts/with-test-seams.mjs --test --experimental-strip-types "test/**\/*.test.mjs"
 * A test run (`--test`) goes through with-tmp-guard.mjs: the tests get a fresh temp folder and the run fails if they leave
 * anything in it. Other runs (generators, benchmarks, fuzzing) are started directly, as before.
 *
 * Files run one at a time (Astra 20261214T195742Z, RL2): a package may list in test/serial-files.json the test files whose
 * timing bounds hold on a machine that is not also running the rest of the suite (the PE/RL event-loop responsiveness tests). A
 * test run whose files include any of them is two guarded runs, one after the other: every other file, in parallel as before,
 * then the listed ones with --test-concurrency=1. Each file runs once: the run's file and glob arguments are expanded as
 * node --test expands them and split in two. Both runs always run; the exit status is the first run's when it failed, else the
 * second's. Nothing is retried and no bound changes. A listed file that does not exist fails the run. A run that names none of
 * the listed files is started exactly as before.
 */
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, globSync, readFileSync } from "node:fs";
import { sep } from "node:path";
import { fileURLToPath } from "node:url";

// When changing the runner marker, update both live seam modules, the
// account helpers, scripts/test-runner-only.mjs and the nine tools that also launch Node directly:
//   packages/core/test/support/mem52/gate-job.py
//   scripts/docs-windows-work-file.test.mjs
//   verification/mem52-d/run-linux.py
//   verification/mem52-linux-a/{run-linux,inspect-matrix,offline-oracle,read-inventory}.py
//   verification/mem52-linux-a/{ordinary-pair,live-oracle}.mjs
const FLAG = "--conditions=irontrellis-test";
const options = (process.env.NODE_OPTIONS ?? "").split(/\s+/).filter((o) => o !== "");
const env = {
  ...process.env,
  NODE_OPTIONS: (options.includes(FLAG) ? options : [...options, FLAG]).join(" "),
  IRONTRELLIS_TEST_RUN: "with-test-seams-v1",
};
const args = process.argv.slice(2);
const GUARD = fileURLToPath(new URL("./with-tmp-guard.mjs", import.meta.url));
const SERIAL_LIST = "test/serial-files.json";
/** Node options that take their value as the next argument (the --flag=value form needs no entry). */
const VALUED = new Set(["--import", "--require", "-r", "--loader", "--experimental-loader", "--conditions", "-C", "--env-file", "--input-type",
  "--test-reporter", "--test-reporter-destination", "--test-name-pattern", "--test-skip-pattern", "--test-concurrency", "--test-timeout",
  "--test-shard", "--test-isolation", "--test-global-setup", "--watch-path"]);

/** The two runs, when this is a test run whose files include a listed one; undefined otherwise (started as before). */
function serialPlan() {
  if (!args.includes("--test") || !existsSync(SERIAL_LIST)) return undefined;
  const listed = JSON.parse(readFileSync(SERIAL_LIST, "utf8")).files;
  if (!Array.isArray(listed) || listed.length === 0 || !listed.every((f) => typeof f === "string" && /^test\/[^*?[\]{}]+\.test\.mjs$/.test(f))) {
    throw new Error(SERIAL_LIST + ": \"files\" must list test files (test/<name>.test.mjs)");
  }
  const missing = listed.filter((f) => !existsSync(f));
  if (missing.length > 0) throw new Error(SERIAL_LIST + " lists files that do not exist: " + missing.join(", "));
  // As node reads them: its options come first; from the first other argument on, every argument is a file or glob (an
  // option written after the glob, as pnpm appends one, is a pattern to node too: it is passed on as one, in the same place).
  const flags = [];
  let i = 0;
  for (; i < args.length && args[i].startsWith("-"); i += 1) flags.push(VALUED.has(args[i]) && i + 1 < args.length ? [args[i], args[++i]] : [args[i]]);
  const inputs = args.slice(i);
  // Each argument expanded as node --test expands it (a file name is a glob that matches itself), node_modules excluded; sorted, once.
  const files = [...new Set(inputs.flatMap((pattern) => globSync(pattern).map((f) => f.split(sep).join("/"))))]
    .filter((f) => !f.split("/").includes("node_modules")).sort();
  const unmatched = inputs.filter((pattern) => globSync(pattern).length === 0);
  const serial = files.filter((f) => listed.includes(f));
  if (serial.length === 0) return undefined;
  const parallel = [...files.filter((f) => !serial.includes(f)), ...unmatched]; // an argument that matched nothing: node reports it
  return { flags, files, parallel, serial };
}

let current;
for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, () => current?.kill(signal));
/** One guarded test run (or a direct run for anything else); resolves its exit code and signal. */
function run(argv) {
  return new Promise((resolve) => {
    current = spawn(process.execPath, argv.includes("--test") ? [GUARD, ...argv] : argv, { stdio: "inherit", env });
    current.on("exit", (code, signal) => resolve({ code, signal }));
  });
}
/** Ends this process as the run ended: by its signal, or with its code. */
function end({ code, signal }) {
  if (signal !== null) { process.removeAllListeners(signal); process.kill(process.pid, signal); return; }
  process.exit(code ?? 1);
}

let plan;
try { plan = serialPlan(); } catch (error) { process.stderr.write("with-test-seams: " + error.message + "\n"); process.exit(1); }
if (plan === undefined) {
  end(await run(args));
} else {
  const { flags, files, parallel, serial } = plan;
  const digest = createHash("sha256").update(files.join("\n")).digest("hex");
  process.stdout.write("# with-test-seams: " + files.length + " test files (sha256 of the sorted list " + digest + "): " + parallel.length +
    " in parallel, then " + serial.length + " one at a time (" + SERIAL_LIST + "): " + serial.join(", ") + "\n");
  const first = parallel.length === 0 ? { code: 0, signal: null } : await run([...flags.flat(), ...parallel]);
  if (first.signal !== null) end(first);
  else {
    process.stdout.write("# with-test-seams: the " + serial.length + " files of " + SERIAL_LIST + ", one at a time (--test-concurrency=1)\n");
    const second = await run([...flags.filter(([f]) => !f.startsWith("--test-concurrency")).flat(), "--test-concurrency=1", ...serial]);
    if (second.signal !== null) end(second);
    else end({ code: first.code !== 0 ? first.code ?? 1 : second.code, signal: null });
  }
}
