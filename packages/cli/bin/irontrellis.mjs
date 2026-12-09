#!/usr/bin/env node
// The `irontrellis` command. Everything lives in dist/ (built with tsc).
//
// SPEC-HEAP-SELF-RAISE-05 R1: before anything of the command runs, a write on a history too large for this heap restarts this
// process in place once with a larger --max-old-space-size, when the machine has the memory. Astra-Sec finding 2 (AS-2): the
// step's module is this file's only static import and holds no command module, so the step removes its restart marker and
// decides before the command graph is loaded, below, by dynamic import.
import { startStep } from "../dist/start.js";

startStep(process.argv);

// MR-469/MR-470: this is the operator's own command, run by a person: it may read a witness policy (IRONTRELLIS_WITNESS_POLICY)
// its account owns. Declared here, at the program's entry, once and before any policy read; main() itself declares nothing, so a
// program that embeds it (and the hook, which runs as the agent's account) keeps Core's default, "agent".
(await import("@ramex-labs/irontrellis")).setWitnessPolicyReader("operator");

const { main } = await import("../dist/cli.js");

// A closed pipe (`irontrellis … | head`) is not an error worth a stack trace.
const quietPipe = (error) => { if (error?.code === "EPIPE") process.exit(process.exitCode ?? 0); throw error; };
process.stdout.on("error", quietPipe);
process.stderr.on("error", quietPipe);

process.exitCode = await main(process.argv.slice(2));
