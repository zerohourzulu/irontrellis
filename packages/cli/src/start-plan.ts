/**
 * SPEC-HEAP-SELF-RAISE-05 R8 and 4.3: the start step's plan for this invocation (start.ts decides it before the command graph is
 * loaded): the write's history and route when the arguments name a write route of heap-routes.ts with its condition met, else
 * undefined. One parse of the arguments with the CLI's own parser and the route's own options (start-table.ts, checked against
 * the command table by test); nothing is read. A parse error means no plan: main() then reports it as always. No command module
 * is among this module's dependencies (Astra-Sec finding 2, AS-2).
 */
import { asksFor, parseArgs } from "./args.ts";
import { GLOBAL_OPTIONS, locateCommand } from "./global-options.ts";
import { planForParsed } from "./heap-routes.ts";
import { COMMAND_NAMES, writeRouteOptions } from "./start-table.ts";

const NAMED: readonly Readonly<{ name: string }>[] = Object.freeze(COMMAND_NAMES.map((name) => Object.freeze({ name })));

export function heapRaisePlan(argv: readonly string[]): Readonly<{ historyPath: string; command: string }> | undefined {
  if (argv.length === 0 || argv[0] === "--help" || argv[0] === "help" || argv[0] === "--version" || argv[0] === "version") return undefined;
  const { command, rest } = locateCommand(argv, NAMED);
  if (command === undefined) return undefined;
  // Only a write route can have a plan (planForParsed gives none to any other command), so only a write route is parsed.
  const options = writeRouteOptions(command.name);
  if (options === undefined) return undefined;
  const specs = [...GLOBAL_OPTIONS, ...options];
  if (asksFor(rest, "--help", specs) || asksFor(rest, "--version", specs)) return undefined; // the command does not run (cli.ts)
  // Arguments that do not parse give no plan (R6, T16): the command then reports its own usage error, and A decides at any check.
  let parsed: ReturnType<typeof parseArgs>;
  try { parsed = parseArgs(rest, specs); } catch { return undefined; }
  return planForParsed(command.name, parsed);
}
