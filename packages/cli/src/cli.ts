/**
 * `irontrellis` entry point: global options, command dispatch, help, and the
 * one place errors are turned into `error: <CODE> — <sentence>` (exit 1) or,
 * with `--json`, `{ "error": { "code", "message", "detail"?, "context"? } }`
 * (`detail`: the engine's message when the sentence does not already carry it;
 * `context`: the engine's machine-readable detail, e.g. the lock path).
 */
import { asksFor, formatOptions, parseArgs, type Parsed } from "./args.ts";
import { COMMANDS, type Command, type Outcome } from "./commands.ts";
import { GLOBAL_OPTIONS, locateCommand } from "./global-options.ts";
import { runSupport, supportHelp, supportIntent } from "./doctor-support.ts";
import { demo } from "./demo.ts";
import { CliError, forgetOpenedHistory, parseTime, readNotes, withStderrSink, type Global } from "./history.ts";
import { BRIEF_GROUP_NAMES, autoBriefingStep } from "./commands.ts";
import { loadBriefingCommands } from "./history.ts";
import { writeCliError } from "./error-output.ts";
import { WINDOWS_GROUP } from "./windows-commands.ts";
import { Lines, TAGLINE, VERSION, dim, header, style, toJson, type Style } from "./output.ts";

export { COMMANDS, demo };

const ALL: readonly Command[] = Object.freeze([...COMMANDS, demo]);

/** The command words in argv and the rest (global-options.ts; the start step's plan uses the same function). */
const locate = (argv: readonly string[]) => locateCommand(argv, ALL);

/** The start step's plan (start-plan.ts), exported here too for the tests that call it with the command table loaded. */
export { heapRaisePlan } from "./start-plan.ts";

const GROUPS: readonly (readonly [string, readonly string[]])[] = [
  ["history", ["init", "status", ...BRIEF_GROUP_NAMES, "verify", "quarantine rotation-batch", "inspect rotation-batch", "repair rotation-batch", "repin", "export", "export verify", "migrate", "capacity", "anchor", "anchor verify"]],
  ["checkpoints", ["checkpoint create", "checkpoint ensure", "checkpoint list", "checkpoint verify", "checkpoint cosign", "checkpoint coverage"]],
  ["owner keys", ["owner status", "owner commit-next-key", "owner rotate-key", "owner recover", "owner export-key-events", "cosign", "upgrade"]],
  ["key custody", ["signer test", "signer ref", "signer list", "signer to-ssh", "doctor"]],
  ["remote witnesses", ["witness add", "witness status", "witness sync", "witness remove", "witness recover-lock"]],
  ["overrides", ["dispositions show", "dispositions record", "dispositions repair"]],
  ["structure", ["agent create", "agent terminate", "role create", "appoint", "unappoint", "succession declare", "succeed", "session admit", "epoch advance"]],
  ["authority", ["grant", "delegate", "prohibit", "revoke"]],
  ["budgets", ["budget declare", "budget update", "budget close", "budget show", "budget headroom"]],
  ["counterparties", ["counterparty register", "counterparty rotate", "counterparty retire", "counterparty receipts"]],
  ["investigation duties", ["duty describe", "duty activate", "duty dispose", "duty contest", "duty inspect"]],
  ["questions", ["authorize", "why", "responsible", "survives", "handover"]],
  ["start here", ["demo"]],
  ...WINDOWS_GROUP,
];

export function mainHelp(s: Style): string {
  const width = Math.max(...ALL.map((c) => c.name.length));
  const lines = [header(s), "", "usage: irontrellis <command> [options]", "       irontrellis <command> --help", ""];
  for (const [title, names] of GROUPS) {
    lines.push(dim(s, title));
    for (const name of names) lines.push(`  ${name.padEnd(width)}  ${ALL.find((c) => c.name === name)!.summary}`);
    lines.push("");
  }
  lines.push(dim(s, "global options"), formatOptions(GLOBAL_OPTIONS), "");
  lines.push(dim(s, "Every command reads or writes one history file. Questions read a captured history; they execute nothing."));
  return `${lines.join("\n")}\n`;
}

export function commandHelp(s: Style, c: Command): string {
  const lines = [header(s), "", `usage: irontrellis ${c.usage}`, "", `  ${c.summary}`, ""];
  if (c.name === "grant" || c.name === "delegate") {
    lines.push("  On Linux, Codex 0.179.0 sent no hook event for later input to a command.",
               "  Omit run-shell if you need each input checked.", "");
  }
  if (c.name === "doctor") lines.push(...supportHelp, "");
  if (c.options.length > 0) lines.push(dim(s, "options"), formatOptions(c.options), "");
  lines.push(dim(s, "global options"), formatOptions(GLOBAL_OPTIONS));
  return `${lines.join("\n")}\n`;
}

function familyHelp(s: Style, word: string, members: readonly Command[]): string {
  const width = Math.max(...members.map((c) => c.name.length));
  return [header(s), "", `usage: irontrellis ${word} <command> [options]`, "",
    ...members.map((c) => `  ${c.name.padEnd(width)}  ${c.summary}`), "", `irontrellis ${members[0]!.name} --help shows the options of one command.`].join("\n") + "\n";
}

const globalOf = (p: Parsed): Global => ({
  history: p.options.get("history") as string | undefined,
  ...(p.options.has("owner") ? { owner: p.options.get("owner") as string } : {}),
  ...(p.options.has("controller") ? { controller: p.options.get("controller") as string } : {}),
  ...(p.options.has("at") ? { at: parseTime(p.options.get("at") as string, "at") } : {}),
  json: p.options.get("json") === true,
  upgradeOffer: (p.options.get("upgrade-offer") as boolean | undefined) ?? process.env.IRONTRELLIS_NO_UPGRADE_OFFER !== "1",
  ...(p.options.has("cosign-dir") ? { cosignDir: p.options.get("cosign-dir") as string } : {}),
  ...(p.options.has("cosign-timeout") ? { cosignTimeout: p.options.get("cosign-timeout") as string } : {}),
});

const wantsJson = (argv: readonly string[]): boolean => argv.includes("--json") || argv.includes("--json=true");

/** Run one invocation; returns the exit code. Output goes to stdout, errors to stderr (or stdout as JSON). */
export async function main(argv: readonly string[], io: { stdout: (text: string) => void; stderr: (text: string) => void } = { stdout: (t) => process.stdout.write(t), stderr: (t) => process.stderr.write(t) }): Promise<number> {
  // Every notice of this invocation (writeStderr) goes to this io, never another invocation's (G3 R5 item 3).
  return withStderrSink(io.stderr, () => runMain(argv, io));
}

// What may stand beside --help and --version: how the text is printed. Beside anything else they may be a value that a script passes on
// (--resource "$R"), and exit 0 would read as the command's own answer: the help goes to stderr then, with exit 2, and nothing runs.
const HOW_PRINTED: ReadonlySet<string> = new Set(["--json", "--json=true", "--no-color", "--color=false"]);
const HELP: ReadonlySet<string> = new Set(["--help", "--help=true", "-h", "help"]), VERSION_ASKED: ReadonlySet<string> = new Set(["--version", "--version=true", "version"]);
const NOT_ALONE = 'nothing was done: --help and --version stand alone. A value that begins with "-" goes in one word with its option (--option=value) or after "--".\n';

async function runMain(argv: readonly string[], io: { stdout: (text: string) => void; stderr: (text: string) => void }): Promise<number> {
  // --no-color before the command is parsed, so help and errors honour it too (the parser accepts it as the global "color").
  const s = style(undefined, argv.includes("--no-color") || argv.includes("--color=false") ? false : undefined);
  const json = wantsJson(argv);
  forgetOpenedHistory();
  try {
    const own = argv.filter((arg) => !HOW_PRINTED.has(arg));
    if (argv.length === 0 || (own.length === 1 && HELP.has(own[0]!))) { io.stdout(mainHelp(s)); return 0; }
    if (own.length === 1 && VERSION_ASKED.has(own[0]!)) { io.stdout(json ? toJson({ irontrellis: VERSION }) : `irontrellis ${VERSION}\n`); return 0; }
    const { command, name, rest } = locate(argv);
    const beside = rest.filter((arg) => !HOW_PRINTED.has(arg));
    if (command !== undefined && beside.length === 1 && beside[0] !== "help" && HELP.has(beside[0]!)) { io.stdout(commandHelp(s, command)); return 0; }
    // Behind a "--" they are plain words: the command runs with them. A -h beside another argument is left to the parser, which refuses every short option.
    const specs = [...GLOBAL_OPTIONS, ...(command?.options ?? [])];
    if ((HELP.has(argv[0]!) && argv[0] !== "-h") || VERSION_ASKED.has(argv[0]!) || ((name === "" || command !== undefined) && (asksFor(rest, "--help", specs) || asksFor(rest, "--version", specs)))) {
      io.stderr(`${command === undefined ? mainHelp(s) : commandHelp(s, command)}\n${NOT_ALONE}`);
      return 2;
    }
    // MR-436 U2: operator-store is not a command on Windows (commands.ts registers it off win32 only); it is refused plainly there.
    if (command === undefined && process.platform === "win32" && argv[0] === "operator-store") throw new CliError("OPERATOR_STORE_NOT_INITIALIZED", undefined, { reason: "NOT_ON_WINDOWS" });
    // The first word of two-word commands: its help, asked alone, is the list of them. Without it that word stays an unknown command.
    const members = command === undefined && beside.length === 1 && HELP.has(beside[0]!) ? ALL.filter((c) => c.name.startsWith(name + " ")) : [];
    if (members.length > 0) { io.stdout(familyHelp(s, name, members)); return 0; }
    if (command === undefined) throw new CliError("UNKNOWN_COMMAND", name === "" ? "no command given" : `unknown command "${name}"`);
    // Keep support validation and collection out of the ordinary refusal recorder and read notes.
    if (command.name === "doctor" && supportIntent(rest)) {
      return withStderrSink(() => {}, () => runSupport(rest, io));
    }
    const parsed = parseArgs(rest, [...GLOBAL_OPTIONS, ...command.options]);
    const g: Global = { ...globalOf(parsed), command: command.name };
    const outcome: Outcome = await command.run(parsed, g);
    // What the read skipped, or how it read the file (openReader): said plainly, in JSON and in the text.
    const notes = [...readNotes];
    // A raw output (export's JSON array) is data for a pipe: its notes go to stderr, never into the data.
    if (outcome.raw !== undefined) for (const note of notes) io.stderr(`note: ${note}\n`);
    if (g.json) {
      const body = notes.length > 0 && outcome.raw === undefined && outcome.json !== null && typeof outcome.json === "object" && !Array.isArray(outcome.json)
        ? { ...(outcome.json as Record<string, unknown>), readNotes: notes } : outcome.json;
      io.stdout(outcome.raw ?? toJson(body));
    } else {
      const out = new Lines();
      if (outcome.raw === undefined) { out.add(header(s)); out.blank(); }
      if (outcome.raw === undefined) for (const note of notes) out.add(s.strong(`note: ${note}`));
      outcome.render(s, out);
      io.stdout(out.text());
    }
    // f25 S6: the sign-in briefing step, after the command's output; it never changes the output or the exit code.
    await autoBriefingStep(command.name, io);
    return outcome.exit ?? 0;
  } catch (error) {
    // f22 step 1: the output step is error-output.ts (moved unchanged), so a test runs the same code.
    // P2: the refusal writer is loaded before the refusal is written (it is not loaded on the ordinary path, M6).
    try { await loadBriefingCommands(); } catch { /* the refusal is written whatever happens to its record */ }
    const exit = writeCliError(error, { argv, style: s, json, io, commandName: (args) => locate(args).command?.name });
    let name: string | undefined;
    try { name = locate(argv).command?.name; } catch { name = undefined; }
    await autoBriefingStep(name, io);
    return exit;
  }
}

export { TAGLINE, VERSION };
