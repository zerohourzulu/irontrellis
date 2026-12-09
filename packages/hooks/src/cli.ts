/**
 * The `irontrellis-hook` command.
 *
 *   irontrellis-hook <agent> <event>            answer one hook invocation (stdin JSON → stdout JSON, exit code)
 *   irontrellis-hook init [--agent <a>] …       create the history and irontrellis-hook.json
 *   irontrellis-hook install <agent> [--write] [--dry-run] [--replace-command c] [--allow-disabled]  print, merge in, or preview the host's hook settings
 *   irontrellis-hook check <agent> <tool> …     dry-run a tool decision (no host involved)
 *   irontrellis-hook session list|release …     the session keys the hook holds (operator)
 *
 * Hook invocations write only the host's answer to stdout; everything meant for
 * a person goes to stderr. Exit codes follow the host protocol (see src/protocols).
 */
import { createRequire } from "node:module";
import { homedir } from "node:os";
import { isAbsolute, relative, resolve } from "node:path";
import type { Readable, Writable } from "node:stream";
import { openHistoryStore, ownerKeysAt } from "@ramex-labs/irontrellis";
import { runHook, openOwner, decideTool, failOpenForRoute, replyFailure, sessionAdmitted, foreignAccountLaunch, foreignParent, type HookIo } from "./hook.ts";
import { pluginEnabled, pluginEvent, pluginShellWarning, readChoices, routeStatus, statusLine, writeChoice } from "./route.ts";
import { homeShort, printedWord, shellPath, shellQuote } from "./protect.ts";
import { CONFIG_ENV, loadConfig, loadConfigFile } from "./config.ts";
import { defaultStateHome } from "./paths.ts";
import { flag, parse, str } from "./argv.ts";
import { protocolFor, PROTOCOL_IDS, type Protocol } from "./protocols/index.ts";
import { HookError, hookFailureText } from "./failure-text.ts";
import { eventKindOf, failureClass, persistCommandFailure, persistFailure } from "./operator-lines.ts";
import { describeChanges, hookCommand, hookExecArgv, init, install, listSessions, pinRuntime, releaseSessions } from "./setup.ts";

/** MR-487 (3): the refusal of an event this hook will not answer as another account (never failOpen), and its record line. */
function refuseForeign(protocol: Protocol, eventName: string, error: HookError): { stdout: string; stderr: string; exitCode: number } {
  const reply = replyFailure(protocol, hookFailureText(error), protocol.toolEvents.includes(eventName), false);
  persistFailure({ operation: eventKindOf(protocol, eventName) }, error, failureClass(error, false), false);
  return reply;
}

/**
 * Verification threads for the hook's process, which opens (replays) the history once per tool call and exits:
 * one worker, not the library's min(4, cores - 1), unless IRONTRELLIS_VERIFY_THREADS says otherwise. One
 * worker takes most of the gain (10,000 events: 2.99 s sequential, 1.93 s with one, 2.13 s with two on
 * 2 vCPUs) without starting four per tool call on a developer machine (docs/history/PERFORMANCE-2026-09-26.md §5.1). The bin applies it.
 */
export const HOOK_VERIFY_THREADS = 1;
export const VERSION: string = (createRequire(import.meta.url)("../package.json") as { version: string }).version;

export type CliIo = Readonly<{ stdin: Readable; stdout: Writable; stderr: Writable; env: Readonly<Record<string, string | undefined>>; cwd: string; now?: () => number }>;

const USAGE = `irontrellis-hook ${VERSION} — run coding agents under IronTrellis (formerly Continuity)

usage:
  irontrellis-hook <agent> <event>                 hook entry point; reads the host's event JSON from stdin
  irontrellis-hook init [options]                  create the history (outside the project) and irontrellis-hook.json
  irontrellis-hook install <agent> [--write|--dry-run]  print, merge into, or preview the host's hook settings
  irontrellis-hook check <agent> <tool> [--input <json>]   dry-run one tool decision
  irontrellis-hook session list [--json]           the session keys the hook holds for the agent
  irontrellis-hook session release <host-session-id> | --all   release a session that ended without SessionEnd
  irontrellis-hook choose --status | --decline | --use-hook | --reset   this project's Claude Code install route (plugin or hook)
  irontrellis-hook choose 1 | 2 | 3                the notice's choices: 1 = --decline, 2 = init --agent claude-code (the plugin route), 3 = --use-hook
  irontrellis-hook statusline                      one line for Claude Code's statusLine setting: whether IronTrellis guards this project
  irontrellis-hook pin-runtime                     record this node and launcher for the IronTrellis plugin (init does it too)
  irontrellis-hook plugin claude-code <event>      the IronTrellis plugin's entry point in Claude Code (reads the event JSON from stdin)
  irontrellis-hook daemon [--socket <path>]        EXPERIMENTAL, off by default: the resident guard; hosts then run
                                                   irontrellis-hook-client <agent> <event>, which runs this hook when the
                                                   daemon cannot answer (socket default ~/.irontrellis/run/irontrellisd.sock)

agents:  ${PROTOCOL_IDS.join(", ")}
events:  claude-code: SessionStart PreToolUse Stop SessionEnd (PostToolUse, UserPromptSubmit accepted, ignored)
         codex:       SessionStart PreToolUse Stop SessionEnd (PostToolUse, UserPromptSubmit accepted, ignored)
         cursor:      sessionStart beforeShellExecution beforeMCPExecution preToolUse stop sessionEnd (afterFileEdit, beforeSubmitPrompt accepted, ignored)

init options:
  --agent <a>          host (default claude-code); also the agent id unless --agent-id is given
  --dir <path>         project directory (default the working directory)
  --history <path>     history file (default ~/.irontrellis/projects/<sha256(project)[0:16]>/history.jsonl,
                       outside the project; IRONTRELLIS_HOME moves ~/.irontrellis)
  --owner <id>         principal id (default principal:owner)
  --controller <id>    controller id (default controller:irontrellis-hook)
  --agent-id <id>      the agent as recorded in the history
  --role <id>          role to appoint the agent to (default role:coding-agent)
  --allow <a,b>        grant these actions on repo:<project> now (e.g. run-shell,write-file); nothing by default
  --expires <t>        expiry of that grant: ms, ISO-8601 or +7d (default +30d)
  --i-understand-same-user-risk
                       required with --allow run-shell: on one OS user, run-shell can read the owner key,
                       so a run-shell grant is equivalent to owner authority
  --force              rewrite an existing irontrellis-hook.json
  --verbose            print every step and the full warnings (also for choose 2); by default, a few lines with each
                       warning in one sentence (irontrellis doctor explains them)
install options:
  --dir <path>         project directory (default the working directory)
  --command <cmd>      how the host should invoke the hook (default for claude-code: this node and this package's
                       launcher, by absolute path; for codex and cursor: irontrellis-hook)
  --write              merge into the settings file instead of printing: adds or replaces only IronTrellis's own
                       hook entries (the plain irontrellis-hook, npx … irontrellis-hook or --command, followed by
                       "<agent> <Event>", in a group for every tool), keeps everything else, prints what changed and
                       the diff; writes atomically; a file already up to date is not rewritten
  --dry-run            show what --write would change (the changes and a diff of the file); writes nothing
  --replace-command <cmd>
                       an earlier --command whose entries are IronTrellis's too: replace them (otherwise an entry
                       running "<cmd> <agent> <Event>" that is not the plain hook is refused as ambiguous)
  --allow-disabled     install although the settings switch every hook off ("disableAllHooks": true); refused otherwise
  --json               machine output
`;

// ---------------------------------------------------------------- tiny option parser (argv.ts)

const DURATION = /^\+(\d+)(ms|s|m|h|d)$/;
const UNIT: Readonly<Record<string, number>> = { ms: 1, s: 1000, m: 60_000, h: 3_600_000, d: 86_400_000 };
const parseTime = (text: string, now: number): number => {
  if (/^\d+$/.test(text)) return Number(text);
  const d = DURATION.exec(text);
  if (d !== null) return now + Number(d[1]) * UNIT[d[2]!]!;
  const parsed = Date.parse(text);
  if (Number.isNaN(parsed)) throw new HookError(`--expires: "${text}" is not milliseconds, an ISO-8601 date or a duration like +7d`);
  return parsed;
};

const readAll = (stream: Readable): Promise<string> => new Promise((resolveText, reject) => {
  const chunks: Buffer[] = [];
  stream.on("data", (chunk: Buffer | string) => chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk));
  stream.on("end", () => resolveText(Buffer.concat(chunks).toString("utf8")));
  stream.on("error", reject);
});

// ---------------------------------------------------------------- commands

/**
 * What the owner publishes for readers (founder decision 4cb): the history id and the first owner keys, in the form
 * `irontrellis verify --expect-history-id / --expect-owner-key` takes (0x hex, lowercase, the key set sorted).
 */
function publishable(history: string): Readonly<{ historyId: string; ownerKeys: readonly string[] }> {
  const store = openHistoryStore(history, { inspect: true, witness: false });
  try {
    const state = store.state();
    return { historyId: state.eventHistoryHashes[0]!, ownerKeys: [...new Set(ownerKeysAt(state, 0).map((k) => k.credential.toLowerCase()))].sort() };
  } finally { store.close(); }
}

/**
 * `init`, and `choose 2` (chosen: init for the plugin route). The plugin route leaves the hook route's install out of the
 * next steps; plain `init` is on it too when the IronTrellis plugin is enabled for the project and the hook route was not
 * chosen (founder's live check 02). The default output is a few plain lines: what is set up, the warnings in one
 * sentence each, the next steps and what to publish, with the home directory as ~; `--verbose` prints every step and the
 * full warnings, as before.
 */
async function initCommand(o: ReturnType<typeof parse>, io: CliIo, now: () => number, chosen: boolean): Promise<number> {
  const out = (text: string): void => { io.stdout.write(text); };
  const err = (text: string): void => { io.stderr.write(text.endsWith("\n") ? text : `${text}\n`); };
  const protocol = protocolFor(str(o, "agent") ?? "claude-code");
  if (protocol === undefined) throw new HookError(`--agent must be one of ${PROTOCOL_IDS.join(", ")}`);
  const allow = (str(o, "allow") ?? "").split(",").map((a) => a.trim()).filter((a) => a.length > 0);
  const home = io.env.HOME !== undefined && io.env.HOME !== "" ? io.env.HOME : homedir();
  const short = (p: string): string => homeShort(p, home), word = (p: string): string => shellPath(p, home);
  const result = await init({
    protocol, project: resolve(io.cwd, str(o, "dir") ?? "."), history: str(o, "history"), stateHome: defaultStateHome(io.env), owner: str(o, "owner"), controller: str(o, "controller"),
    agentId: str(o, "agent-id"), roleId: str(o, "role"), allow, expiresAt: parseTime(str(o, "expires") ?? "+30d", now()), force: flag(o, "force"),
    acceptSameUserRisk: flag(o, "i-understand-same-user-risk"), now, showPath: short,
  });
  const project = result.config.project;
  const onPlugin = chosen || (protocol.id === "claude-code" && pluginEnabled(project, io.env) && readChoices(io.env).projects[project]?.choice !== "use-hook");
  const publish = publishable(result.history);
  const verbose = flag(o, "verbose");
  // The warnings go to stderr, so they are seen even with --json.
  if (flag(o, "json") || verbose) err(`\n${result.warnings.join("\n\n")}\n`);
  if (flag(o, "json")) {
    out(`${JSON.stringify({ configFile: result.configFile, history: result.history, stateDir: result.stateDir, ownerKey: result.ownerKey, created: result.created, steps: result.steps, grant: result.grant ?? null, gitignores: result.gitignores, warnings: result.warnings, notes: result.notes, pluginRoute: onPlugin, publish }, null, 2)}\n`);
    return 0;
  }
  const fromProject = relative(project, result.stateDir), inside = fromProject === "" || (!fromProject.startsWith("..") && !isAbsolute(fromProject));
  const newSession = "Start a new Claude Code session in this project: the guard admits a session when it starts.";
  if (verbose) {
    out(`irontrellis-hook init (${protocol.name})\n${result.steps.map((s) => `  ${s}\n`).join("")}`);
    out(`state: ${result.stateDir} holds the history, the owner key, session keys and handovers (0700/0600)${inside ? "" : "; it is outside the project and out of version control, so back it up separately"}\n`);
  } else {
    out(`${chosen ? `IronTrellis is set up here (the plugin route). ${newSession}`
      : onPlugin ? `IronTrellis is set up here, and you're on the plugin route: the IronTrellis plugin is enabled, so no hook install is needed. ${newSession}`
      : `IronTrellis is set up for ${short(project)} (${protocol.name}).`}\n`);
    out(`Its history and keys are in ${short(result.stateDir)}${process.platform === "win32" ? "\\" : "/"}${inside ? ", inside the project" : ", outside the project: back that folder up separately"}.\n`);
    // The warnings stay, one sentence each (stderr, as above); doctor explains them.
    err(`\nWarnings (irontrellis doctor ${word(result.history)} explains them; --verbose shows every note):\n${result.notes.map((n) => `  - ${n}`).join("\n")}\n`);
  }
  // The plugin route has no install step (the coordinator, 2026-10-23); the grant names the project's full path (a resource, not a path the shell expands).
  const next = [
    ...(onPlugin ? [] : [`  irontrellis-hook install ${protocol.id} --write        # add the hooks to ${protocol.install("irontrellis-hook").path}`]),
    ...(result.grant === undefined ? [`  irontrellis --history ${word(result.history)} grant <id> --to ${printedWord(result.config.agentId)} --actions write-file --resources ${printedWord(`repo:${project}`)} --expires ${printedWord("+7d")}`] : []),
  ];
  // MR-458 (c)4: on Windows the printed commands are quoted for PowerShell, and the heading says so.
  const shellNote = process.platform === "win32" ? " (PowerShell)" : "";
  if (next.length > 0) out(`${verbose ? "" : "\n"}next${shellNote}:\n${next.map((line) => `${line}\n`).join("")}`);
  out(`\nPublish these where readers can check them independently of this file:\n  history id  ${publish.historyId}\n${publish.ownerKeys.map((k) => `  owner key   ${k}\n`).join("")}`);
  out(`A reader checks them with${shellNote}: irontrellis --history ${word(result.history)} verify --expect-history-id ${publish.historyId}${publish.ownerKeys.map((k) => ` --expect-owner-key ${k}`).join("")}\n`);
  if (verbose && onPlugin) out(`${chosen ? "IronTrellis is set up here (the plugin route)." : "You're on the plugin route: the IronTrellis plugin is enabled here, so no hook install is needed."} ${newSession}\n`);
  return 0;
}

/** The start step's plan (start-plan.ts), exported here too for the tests that call it with the command graph loaded. */
export { hookHeapRaisePlan } from "./start-plan.ts";

export async function main(argv: readonly string[], io: CliIo): Promise<number> {
  const o = parse(argv);
  const now = io.now ?? (() => Date.now());
  const hookIo: HookIo = { env: io.env, cwd: io.cwd, now };
  const [first, second] = o.positionals;
  const out = (text: string): void => { io.stdout.write(text); };
  const err = (text: string): void => { io.stderr.write(text.endsWith("\n") ? text : `${text}\n`); };
  // `--version` alone has no positional: check it before the usage fallback, or it prints the usage and exits 1.
  if (!flag(o, "help") && (flag(o, "version") || first === "version")) { out(`${VERSION}\n`); return 0; }
  if (first === undefined || flag(o, "help") || first === "help") { out(USAGE); return first === undefined && !flag(o, "help") ? 1 : 0; }
  try {
    switch (first) {
      case "init": return await initCommand(o, io, now, false);
      case "daemon": {
        // EXPERIMENTAL resident guard (daemon.ts); loaded only here, so a hook call pays nothing for it.
        const { defaultSocketPath, startDaemon } = await import("./daemon.ts");
        const daemon = await startDaemon(str(o, "socket") ?? defaultSocketPath(io.env));
        out(`irontrellis-hook daemon: EXPERIMENTAL; listening on ${daemon.socketPath} (pid ${process.pid}); same-user mode\n`);
        await new Promise<void>((resolve) => { process.once("SIGINT", resolve); process.once("SIGTERM", resolve); });
        await daemon.close();
        err(`irontrellis-hook daemon: stopped (${daemon.stats.answered} answered, ${daemon.stats.fallbacks} sent to the hook; ${daemon.cache.stats.opens} opens, ${daemon.cache.stats.hits} warm)`);
        return 0;
      }
      case "install": {
        const protocol = protocolFor(second ?? "");
        if (protocol === undefined) throw new HookError(`install needs an agent: ${PROTOCOL_IDS.join(", ")}`);
        const dryRun = flag(o, "dry-run");
        const replaceCommand = str(o, "replace-command"), given = str(o, "command");
        // MR-439 item 4: Claude Code on Windows gets the exec form (hookExecArgv), with no shell; --command keeps a shell command.
        const exec = given === undefined && protocol.id === "claude-code" && process.platform === "win32" ? hookExecArgv(io.env) : undefined;
        const command = given ?? (exec !== undefined ? exec.map(shellQuote).join(" ") : protocol.id !== "claude-code" && process.platform === "win32" ? "irontrellis-hook" : hookCommand(io.env, protocol.id));
        const result = install(protocol, resolve(io.cwd, str(o, "dir") ?? "."), command, flag(o, "write") && !dryRun, {
          ...(replaceCommand === undefined ? {} : { replaceCommand }), ...(flag(o, "allow-disabled") ? { allowDisabled: true } : {}), ...(exec === undefined ? {} : { exec }),
        });
        for (const warning of result.warnings) err(warning);
        if (flag(o, "json")) {
          out(`${JSON.stringify({ file: result.file, written: result.written, changed: result.changed, changes: result.changes, diff: result.diff, warnings: result.warnings, settings: result.settings }, null, 2)}\n`);
          return 0;
        }
        const summary = describeChanges(result.changes).join("\n");
        if (dryRun) {
          out(result.changed ? `would update ${result.file}:\n${summary}\n\n${result.diff}` : `${result.file} is up to date; nothing would change:\n${summary}\n`);
          return 0;
        }
        if (flag(o, "write")) {
          out(result.written ? `updated ${result.file}:\n${summary}\n\n${result.diff}` : `${result.file} is up to date; nothing written:\n${summary}\n`);
          return 0;
        }
        out(`${JSON.stringify(result.settings, null, 2)}\n`);
        err(`# ${protocol.name} hook settings for ${result.file} (rerun with --write to merge them in, --dry-run to see the diff)\n${summary}`);
        return 0;
      }
      case "check": {
        const protocol = protocolFor(second ?? "");
        const tool = o.positionals[2];
        if (protocol === undefined || tool === undefined) throw new HookError(`check needs an agent (${PROTOCOL_IDS.join(", ")}) and a tool name`);
        const input = str(o, "input");
        const config = loadConfig(io.env, resolve(io.cwd, str(o, "dir") ?? "."));
        const owner = openOwner(config, now);
        // A dry run has no host session, so the session check is skipped; everything else is as the hook decides.
        const decision = decideTool(owner, config, {
          kind: "tool", sessionId: "check", cwd: config.project, toolName: tool, toolInput: input === undefined ? {} : (JSON.parse(input) as Record<string, unknown>),
          toolUseId: undefined, canAsk: true, mcpServer: undefined, deferTo: undefined,
        }, now(), { checkSession: false });
        out(flag(o, "json") ? `${JSON.stringify(decision)}\n` : `${decision.verdict.toUpperCase()}  ${decision.reason}\n`);
        return decision.verdict === "deny" ? 2 : 0;
      }
      case "session": {
        const config = loadConfig(io.env, resolve(io.cwd, str(o, "dir") ?? "."));
        if (second === "list") {
          const entries = listSessions(config, now());
          if (flag(o, "json")) { out(`${JSON.stringify(entries, null, 2)}\n`); return 0; }
          out(entries.length === 0 ? `no session keys held for ${config.agentId}\n` : entries.map((e) => `${e.released ? "released" : e.current ? "live    " : "stale   "}  ${e.hostSessionId ?? "?"}  ${e.sessionId}  ${e.keyFile}\n`).join(""));
          return 0;
        }
        if (second === "release") {
          const host = o.positionals[2];
          if (host === undefined && !flag(o, "all")) throw new HookError("session release needs a host session id or --all");
          const released = releaseSessions(config, host, now());
          out(released.length === 0 ? "nothing released\n" : released.map((e) => `released ${e.hostSessionId ?? "?"} (${e.sessionId}); the next SessionStart fences it\n`).join(""));
          return released.length === 0 ? 1 : 0;
        }
        throw new HookError("session needs list or release");
      }
      case "pin-runtime": {
        const pin = pinRuntime(defaultStateHome(io.env), io.env);
        out(`plugin runtime ${pin.file} written: the IronTrellis plugin runs ${pin.node} ${pin.launcher}\n`);
        return 0;
      }
      case "choose": {
        // The notice's numbers (founder's live check 01): 1 = --decline, 2 = init --agent claude-code, 3 = --use-hook.
        const NUMBERS: Readonly<Record<string, string>> = { "1": "decline", "2": "init", "3": "use-hook" };
        const numbered = second !== undefined && Object.hasOwn(NUMBERS, second) ? NUMBERS[second] : undefined;
        if (second !== undefined && (numbered === undefined || o.positionals.length > 2)) throw new HookError(`choose: "${second}" is not 1, 2 or 3 (1 = --decline, 2 = init --agent claude-code, 3 = --use-hook)`);
        if (numbered === "init") {
          if (["status", "decline", "use-hook", "reset"].some((f) => flag(o, f))) throw new HookError("choose 2 takes no other choice");
          const dir = str(o, "dir");
          const code = await initCommand(parse(["init", "--agent", "claude-code", ...(dir === undefined ? [] : ["--dir", dir]), ...(flag(o, "verbose") ? ["--verbose"] : [])]), io, now, true);
          // MR-473: choose 2 is the plugin route, which is not supported on Windows in this release.
          const noShell = pluginShellWarning(io.env);
          if (code === 0 && noShell !== undefined) err(`WARNING: ${noShell}.`);
          return code;
        }
        const status = routeStatus(io.env, resolve(io.cwd, str(o, "dir") ?? "."));
        const picks = numbered !== undefined ? [numbered, ...["status", "decline", "use-hook", "reset"].filter((f) => flag(o, f))] : ["status", "decline", "use-hook", "reset"].filter((f) => flag(o, f));
        if (picks.length !== 1) throw new HookError("choose needs exactly one of 1, 2, 3, --status, --decline, --use-hook, --reset");
        const describeStatus = (s: typeof status): string => [
          `project: ${s.project}`,
          `route:   ${s.state}${s.state === "plugin" ? ` (config ${s.config})` : s.state === "hook" || s.state === "both" ? ` (verified hook entries in ${s.hook.files.join(", ")})` : ""}`,
          `plugin:  ${s.pluginEnabled ? "enabled" : "not enabled"} in the Claude Code settings`,
          `choice:  ${s.choice ?? "none"} (${s.choiceFile}${s.choiceCorrupt ? "; the file is unreadable and is treated as no choice" : ""})`,
          ...s.hook.unrecognized.map((u) => `warning: unrecognized IronTrellis hook entry: ${u}`),
          ...(s.hooksDisabled ? ["warning: Claude Code's \"disableAllHooks\": true is set, so no hook runs and IronTrellis guards nothing here"] : []),
          // MR-480: a settings file that could switch every hook off cannot be loaded.
          ...(s.hooksSwitch.state === "unknown" ? [`warning: cannot tell whether Claude Code runs hooks here: ${s.hooksSwitch.file} could not be loaded (${s.hooksSwitch.why}); IronTrellis may guard nothing`] : []),
          // MR-473: the plugin route chosen, set up or enabled on Windows, where it is not supported in this release.
          ...((s.state === "plugin" || s.state === "both" || s.pluginEnabled) && pluginShellWarning(io.env) !== undefined ? [`warning: ${pluginShellWarning(io.env)}`] : []),
        ].join("\n");
        if (picks[0] === "status") { out(flag(o, "json") ? `${JSON.stringify(status, null, 2)}\n` : `${describeStatus(status)}\n`); return 0; }
        if (picks[0] === "reset") { const file = writeChoice(io.env, status.project, undefined, now()); out(`no route choice for ${status.project} (${file})\n`); return 0; }
        // A choice is for an unconfigured project only: with a config or a verified hook route the guard runs whatever is stored.
        if (status.state === "plugin" || status.state === "hook" || status.state === "both") {
          err(`irontrellis-hook choose: ${status.project} is set up (${status.state}); a choice applies only to a project without IronTrellis`);
          return 1;
        }
        const file = writeChoice(io.env, status.project, picks[0] === "decline" ? "declined" : "use-hook", now());
        out(picks[0] === "decline"
          ? `IronTrellis is off for ${status.project} (recorded in ${file}); the plugin stays silent here. Undo: irontrellis-hook choose --reset\n`
          : `the hook route is chosen for ${status.project} (recorded in ${file}); finish it:\n  irontrellis-hook init --agent claude-code\n  irontrellis-hook install claude-code --write\n`);
        return 0;
      }
      case "statusline": {
        // Claude Code's statusLine command gets the session's JSON on stdin (workspace.project_dir, cwd); run by hand, a terminal.
        let dir = str(o, "dir"), session: string | undefined;
        try {
          const text = (io.stdin as { isTTY?: boolean }).isTTY === true ? "" : await readAll(io.stdin);
          const doc: unknown = text.trim() === "" ? undefined : JSON.parse(text);
          const workspace = doc !== null && typeof doc === "object" ? (doc as Record<string, unknown>).workspace : undefined;
          const from = workspace !== null && typeof workspace === "object" ? (workspace as Record<string, unknown>).project_dir : undefined;
          const cwd = doc !== null && typeof doc === "object" ? (doc as Record<string, unknown>).cwd : undefined;
          const id = doc !== null && typeof doc === "object" ? (doc as Record<string, unknown>).session_id : undefined;
          if (dir === undefined) dir = typeof from === "string" && from !== "" ? from : typeof cwd === "string" && cwd !== "" ? cwd : undefined;
          if (typeof id === "string" && id !== "") session = id;
        } catch { /* no session JSON: the working directory's project */ }
        try {
          const env = dir === undefined ? io.env : { ...io.env, CLAUDE_PROJECT_DIR: resolve(io.cwd, dir) };
          const status = routeStatus(env, io.cwd);
          // Founder's live check 02: a guarded project, but this session started before it was set up (not admitted).
          let admitted: boolean | undefined;
          if (session !== undefined && status.config !== undefined && ["plugin", "hook", "both"].includes(status.state)) {
            try { admitted = sessionAdmitted(loadConfigFile(status.config), session); } catch { admitted = undefined; }
          }
          out(`${statusLine(status, admitted)}\n`);
        } catch (error) {
          out(`IronTrellis: status unavailable (${error instanceof Error ? error.message : String(error)})\n`);
        }
        return 0;
      }
      case "plugin": {
        const protocol = protocolFor("claude-code")!;
        const event = o.positionals[2];
        if (second !== "claude-code" || event === undefined || !protocol.events.includes(event)) { err(`irontrellis-hook plugin: usage: plugin claude-code <${protocol.events.join("|")}>`); return 1; }
        const emit = (reply: { stdout: string; stderr: string; exitCode: number }): number => { if (reply.stdout !== "") out(reply.stdout); if (reply.stderr !== "") err(reply.stderr); return reply.exitCode; };
        const foreignHere = foreignAccountLaunch(io.env) ?? foreignParent();
        if (foreignHere !== undefined) return emit(refuseForeign(protocol, event, foreignHere));
        let payload: Record<string, unknown> = {};
        try {
          const text = await readAll(io.stdin), parsed: unknown = text.trim() === "" ? {} : JSON.parse(text);
          if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) payload = parsed as Record<string, unknown>;
          else throw new HookError("stdin must be a JSON object");
        } catch (error) {
          // Unreadable input: the guard refuses it where it enforces (exit 2 for a tool call), and only there.
          // MR-481: a config that could not be examined is refused like a guarded project's, never let through as unconfigured.
          let guardedHere: boolean;
          try { guardedHere = routeStatus(io.env, io.cwd).state === "plugin"; } catch { guardedHere = true; }
          if (!guardedHere) return 0;
          // f22 step 5 (G9): the reply names its code and next step; the parser's own text is not shown.
          const unread = new HookError(`stdin is not a JSON object (${event})`, "HOOK_INPUT_INVALID"), toolEvent = protocol.toolEvents.includes(event), failOpen = failOpenForRoute(io.env, io.cwd);
          const reply = replyFailure(protocol, hookFailureText(unread), toolEvent, failOpen);
          persistFailure({ operation: eventKindOf(protocol, event) }, unread, "malformed-input", toolEvent && failOpen); // f25 P3: after the reply is built
          return emit(reply);
        }
        // `via: "plugin"`: this guard runs for the plugin, not for a settings hook (the both-routes warning is the hook's to give).
        return emit(await pluginEvent(event, payload, { env: io.env, cwd: io.cwd, now }, (config, project) => runHook(protocol, event, payload, { ...hookIo, env: { ...io.env, [CONFIG_ENV]: config, CLAUDE_PROJECT_DIR: project }, via: "plugin" })));
      }
      default: {
        const protocol = protocolFor(first);
        if (protocol === undefined) { err(`irontrellis-hook: unknown command or agent "${first}" (agents: ${PROTOCOL_IDS.join(", ")})\n${USAGE}`); return 1; }
        if (second === undefined || !protocol.events.includes(second)) { err(`irontrellis-hook: ${protocol.name} event must be one of ${protocol.events.join(", ")}`); return 1; }
        const emit = (reply: { stdout: string; stderr: string; exitCode: number }): number => {
          if (reply.stdout !== "") out(reply.stdout);
          if (reply.stderr !== "") err(reply.stderr);
          return reply.exitCode;
        };
        // A tool event the hook cannot read is refused (exit 2 / deny) unless the config says failOpen.
        const isToolEvent = protocol.toolEvents.includes(second);
        // MR-487 (3): started as another account: refused before stdin is read (an unreadable event never fails open here).
        const foreignHere = foreignAccountLaunch(io.env) ?? foreignParent();
        if (foreignHere !== undefined) return emit(refuseForeign(protocol, second, foreignHere));
        // f22 step 5 (G9): the reply to the agent names its code and next step (hookFailureText).
        const unreadable = (message: string, error: unknown = new HookError(message, "HOOK_INPUT_INVALID")): number => {
          const failOpen = isToolEvent && failOpenForRoute(io.env, io.cwd);
          const reply = replyFailure(protocol, hookFailureText(error), isToolEvent, failOpen);
          persistFailure({ operation: eventKindOf(protocol, second) }, error, failureClass(error, false), failOpen); // f25 P3: after the reply is built
          return emit(reply);
        };
        try {
          const text = await readAll(io.stdin);
          let payload: unknown;
          try { payload = text.trim() === "" ? {} : JSON.parse(text); } catch { return unreadable(`stdin is not JSON (${second})`); }
          if (payload === null || typeof payload !== "object" || Array.isArray(payload)) return unreadable(`stdin must be a JSON object (${second})`);
          return emit(await runHook(protocol, second, payload as Record<string, unknown>, hookIo));
        } catch (error) {
          return unreadable("", error);
        }
      }
    }
  } catch (error) {
    err(hookFailureLine(error, COMMANDS.has(first) ? first : "hook"));
    return 1;
  }
}
/** The hook's own commands (and the agents it answers for): the operation an operator-record line names; anything else is "hook". */
const COMMANDS: ReadonlySet<string> = new Set(["init", "install", "check", "session", "pin-runtime", "choose", "statusline", "plugin", "daemon", ...PROTOCOL_IDS]);

/** The command's catch-all output for a failure (f22 step 1: moved out of main, so a test runs the same code; f22 step 5: its code, effect and next step, hookFailureText). */
export function hookFailureLine(error: unknown, command = "hook"): string {
  const line = hookFailureText(error);
  // f25 P2: the line's text is final; its operator-record line follows (never thrown, never changes the text).
  persistCommandFailure(error, command);
  return line;
}
