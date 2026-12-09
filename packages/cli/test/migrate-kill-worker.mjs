// Worker for the CLI migration-resume test (overrides.test.mjs, Astra's G3 R2 item 2): runs the built CLI's `main` with
// the given argv and kills itself with SIGKILL (a real kill, not process.exit) when the migration reaches the named step.
// The hook is set on the same core module the CLI loads (packages/core/dist/migrate.js, one instance per process).
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = fileURLToPath(new URL(".", import.meta.url));
const { setMigrationCutHookForTests } = await import(resolve(here, "../../core/test/support/seams-live.mjs"));
const { main } = await import(resolve(here, "../dist/cli.js"));
const [cut, ...argv] = process.argv.slice(2);
setMigrationCutHookForTests((name) => {
  if (name !== cut) return;
  process.stdout.write(`CUT ${name}\n`);
  process.kill(process.pid, "SIGKILL");
});
process.exitCode = await main(argv);
