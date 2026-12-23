// Item 17 step 1 (Astra 20261213T074423Z, Q1): a process whose command line is a launcher's session event, but which calls the
// command's main WITHOUT the route value the launcher would hand down (a value lost at the hand-off). Usage:
//   node lost-route-driver.mjs <the hook's arguments...>   (stdin: the event)
import { fileURLToPath } from "node:url";
const cli = await import(new URL("../../dist/cli.js", import.meta.url).href);
void fileURLToPath;
process.exitCode = await cli.main(process.argv.slice(2), { stdin: process.stdin, stdout: process.stdout, stderr: process.stderr, env: process.env, cwd: process.cwd() });
