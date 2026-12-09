/**
 * The irontrellis command's global options, and how its command words are found in argv. No command module is among this
 * module's dependencies, so the start step's plan uses it before the command graph loads (Astra-Sec finding 2, AS-2); cli.ts
 * uses the same two.
 */
import type { OptionSpec } from "./args.ts";

export const GLOBAL_OPTIONS: readonly OptionSpec[] = [
  { name: "history", kind: "string", help: "the history file (or IRONTRELLIS_HISTORY)", value: "<file>" },
  { name: "owner", kind: "string", help: "owner id (init: default owner; otherwise read from the history)", value: "<id>", identifier: true },
  { name: "controller", kind: "string", help: "controller id (init: default the owner; otherwise read from the history's agents)", value: "<id>", identifier: true },
  { name: "at", kind: "string", help: "evaluation time for questions (default: now)", value: "<ms|ISO>" },
  { name: "json", kind: "boolean", help: "print one JSON document (bigints as decimal strings)" },
  { name: "upgrade-offer", kind: "boolean", help: "--no-upgrade-offer skips the upgrade prompt on an older history and keeps the recovery warning (IRONTRELLIS_NO_UPGRADE_OFFER=1)" },
  { name: "cosign-dir", kind: "string", help: "owner writes: collect the other owners' signatures through this private directory when the owner policy needs more than your key (irontrellis cosign signs there); the command waits", value: "<dir>" },
  { name: "cosign-timeout", kind: "string", help: "with --cosign-dir: how long the whole command waits for co-signatures (default 1h, at most 24h)", value: "<30m|2h|…>" },
  { name: "color", kind: "boolean", help: "--no-color: no ANSI colour (so does NO_COLOR; FORCE_COLOR gives colour without a terminal)" },
  { name: "help", kind: "boolean", help: "show help" },
  { name: "version", kind: "boolean", help: "print the version" },
];

const VALUED_GLOBALS = new Set(GLOBAL_OPTIONS.filter((o) => o.kind !== "boolean").map((o) => `--${o.name}`));

/**
 * Locate the command words in argv: the first token that is neither an option
 * nor the value of a valued global option, plus the adjacent next token when
 * the two together name a command (`agent create`, `session admit` …). `all` is the command table (cli.ts), or the start
 * step's table of names (start-plan.ts).
 */
export function locateCommand<C extends Readonly<{ name: string }>>(argv: readonly string[], all: readonly C[]): { command: C | undefined; name: string; rest: string[] } {
  let index = 0;
  while (index < argv.length) {
    const token = argv[index]!;
    if (token === "--") break;
    if (token.startsWith("--")) { index += VALUED_GLOBALS.has(token) ? 2 : 1; continue; }
    if (token.startsWith("-")) { index += 1; continue; }
    break;
  }
  const first = argv[index], second = argv[index + 1];
  if (first === undefined || first === "--") return { command: undefined, name: "", rest: [...argv] };
  const two = second !== undefined && !second.startsWith("-") ? all.find((c) => c.name === `${first} ${second}`) : undefined;
  const command = two ?? all.find((c) => c.name === first);
  const width = two === undefined ? 1 : 2;
  // Removing the command words must not make an option before them and a word after them neighbours: a bare flag before
  // the command is given its value explicitly, so it cannot take a following `true`/`false` as one (`--json status false`
  // is then the stray argument `false`, a usage error, never `--json false`). Found by fuzz/targets/cli-args.mjs.
  const before = argv.slice(0, index).map((token, at) => (token.startsWith("--") && token !== "--" && !token.includes("=") && !VALUED_GLOBALS.has(token)
    && !token.startsWith("--no-") && !(at > 0 && VALUED_GLOBALS.has(argv[at - 1]!)) ? `${token}=true` : token));
  return { command, name: argv.slice(index, index + width).join(" "), rest: [...before, ...argv.slice(index + width)] };
}
