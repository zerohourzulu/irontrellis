#!/usr/bin/env node
// The `irontrellis-hook` command. Everything lives in dist/ (built with tsc).
//
// SPEC-HEAP-SELF-RAISE-05 R1: init (and choose 2) on an existing history too large for this heap restarts this process in place
// once with a larger --max-old-space-size, when the machine has the memory. Every other command has no plan and runs as before.
// Astra-Sec finding 2 (AS-2): the step's module (dist/start.js) is the first module this file loads, and it holds no command
// module, so the step removes its restart marker and decides before core and the command graph are loaded, below, by dynamic
// import.
// MR-465 (KI 60, partial): a guard that cannot load (dist/ or core broken or missing, or a throw before main) refuses a guard
// event: exit 2 with "IronTrellis: the guard failed to load (...); refused" on stderr, which Codex and Cursor need to block
// (Codex: a failed run never blocks; Windows entries have no wrapper); any other command exits 1 with the reason. The guard
// events are bin/guard-events.mjs's (the one list the installer and the protocols read), loaded only on that path, so dist/start.js
// stays the first module loaded. A node that cannot start at all is outside this file.
let main;
try {
  const { startStep } = await import("../dist/start.js");
  startStep(process.argv);

  const { setDefaultVerifyThreads } = await import("@ramex-labs/irontrellis");
  const cli = await import("../dist/cli.js");

  // Short-lived: one verification worker by default (IRONTRELLIS_VERIFY_THREADS still decides when set).
  setDefaultVerifyThreads(cli.HOOK_VERIFY_THREADS);
  main = cli.main;
} catch (error) {
  const why = String(error?.code ?? error?.name ?? "Error") + ": " + String(error?.message ?? error).split("\n")[0].slice(0, 300);
  let guard = true; // a guard event unless this can be told otherwise: refusing is the safe answer
  try { guard = (await import("./guard-events.mjs")).isGuardEvent(process.argv.slice(2)); } catch { /* keep refusing */ }
  process.stderr.write(`IronTrellis: the guard failed to load (${why})${guard ? "; refused" : ""}\n`);
  process.exit(guard ? 2 : 1);
}

// A closed pipe is not an error worth a stack trace.
const quietPipe = (error) => { if (error?.code === "EPIPE") process.exit(process.exitCode ?? 0); throw error; };
process.stdout.on("error", quietPipe);
process.stderr.on("error", quietPipe);

process.exitCode = await main(process.argv.slice(2), { stdin: process.stdin, stdout: process.stdout, stderr: process.stderr, env: process.env, cwd: process.cwd() });
