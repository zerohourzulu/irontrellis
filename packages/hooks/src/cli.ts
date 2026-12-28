/**
 * The `irontrellis-hook` command.
 *
 *   irontrellis-hook <agent> <event>            answer one hook invocation (stdin JSON → stdout JSON, exit code)
 *   irontrellis-hook init [--agent <a>] …       create the history and irontrellis-hook.json
 *   irontrellis-hook install <agent> …          review or install the host's hook settings
 *   irontrellis-hook check <agent> <tool> …     dry-run a tool decision (no host involved)
 *   irontrellis-hook session list|release …     the session keys the hook holds (operator)
 *
 * Hook invocations write only the host's answer to stdout; everything meant for
 * a person goes to stderr. Exit codes follow the host protocol (see src/protocols).
 */
import { realpathSync } from "node:fs";
import { createRequire } from "node:module";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import type { Readable, Writable } from "node:stream";
import { openHistoryStore, ownerKeysAt } from "@ramex-labs/irontrellis";
import { runAccountHook, runHook, openOwner, decideTool, failOpenForRoute, replyFailure, sessionAdmitted, foreignAccountLaunch, foreignParent, type HookIo, type RouteValue, type SessionKeyProblem } from "./hook.ts";
import { accountLaunchForm, ACCOUNT_REFUSAL, unverifiedEntryMessage } from "./guard-entry.ts";
import { pluginEnabled, pluginEvent, pluginShellWarning, readChoices, routeStatus, statusLine, writeChoice } from "./route.ts";
import { homeShort, powershellQuote, printedWord, shellPath, shellQuote } from "./protect.ts";
import { CONFIG_ENV, CONFIG_FILE, loadConfig, loadConfigFile } from "./config.ts";
import { canonicalProject, defaultStateHome } from "./paths.ts";
import { accountPlatform, COMMAND_GRAMMAR, configurationProblem, expiryTime, flag, MAX_GRANT_ACTIONS, parse, sessionReleaseArgument, singleGrantResource, str } from "./argv.ts";
import { protocolFor, PROTOCOL_IDS, type Protocol } from "./protocols/index.ts";
import { ADDED_READ_ONLY } from "./protocols/claude-code.ts";
import { AccountInputError } from "./hook-error.ts";
import { HookError, hookFailure, hookFailureText } from "./failure-text.ts";
import { eventKindOf, failureClass, persistCommandFailure, persistFailure } from "./operator-lines.ts";
import { handOver } from "./handover.ts";
import { describeChanges, heldSessionText, hookCommand, hookExecArgv, init, initStateRoot, install, listSessions, pinRuntime, releaseSessions, unsignedHeadText, type LastingNames } from "./setup.ts";

/** MR-487 (3): the refusal of an event this hook will not answer as another account (never failOpen), and its record line. */
async function refuseForeign(protocol: Protocol, eventName: string, error: HookError): Promise<{ stdout: string; stderr: string; exitCode: number }> {
  const reply = replyFailure(protocol, hookFailureText(error), protocol.toolEvents.includes(eventName), false);
  if (protocol.toolEvents.includes(eventName)) await handOver(reply); // item 17 L4: the reply first, the line after "written"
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

export type CliIo = Readonly<{ stdin: Readable; stdout: Writable; stderr: Writable; env: Readonly<Record<string, string | undefined>>; cwd: string; now?: () => number;
  /** STEP-1-DESIGN-05-r3 B2: the route the launcher worked out (or "off"); a caller of main in its own process may say "direct". */
  route?: RouteValue }>;

const USAGE = `irontrellis-hook ${VERSION} — run coding agents under IronTrellis (formerly Continuity)

usage:
${accountPlatform ? "  Use install to generate the host's event commands. Keep the generated arguments intact."
    : "  irontrellis-hook <agent> <event>                 hook entry point; reads the host's event JSON from stdin"}
  irontrellis-hook init [options]                  prepare the history and irontrellis-hook.json
${accountPlatform ? `  irontrellis-hook install <agent> [--plugin] --scope project --dir <path> [--write]
  irontrellis-hook install <agent> [--plugin] --scope user --account-policy <file> [--write]
  irontrellis-hook install <agent> --remove [--plugin|--client] --scope project --dir <absolute-path> [--dry-run|--write] [--json]
  irontrellis-hook install <agent> --remove [--plugin|--client] --scope user --account-policy <absolute-file> [--dry-run|--write] [--json]
  irontrellis-hook install --break-stale-lock [--write]  review an interrupted install`
    : process.platform === "win32" ? "  irontrellis-hook install <agent> [--dir <path>] [--write|--dry-run]  preview with --dry-run before writing"
    : "  irontrellis-hook install <agent> [--write|--dry-run]  print, merge into, or preview the host's hook settings"}
  irontrellis-hook check <agent> <tool> [--input <json>] [--dir <path>] [--json]
                                                   check one tool locally without a session${accountPlatform ? "\n  check reports the physical project path on stderr if its spelling differs." : ""}
  check uses the selected policy and reports a different configured host on stderr.
  irontrellis-hook session list [--dir <path>] [--json]   list session keys for the configured agent
  irontrellis-hook session release <host-session-id> [--dir <path>]
  irontrellis-hook session release --host-id-hex=<hex> [--dir <path>]   copy the full argument from session list
  irontrellis-hook session release --all [--dir <path>]
                                                   release one session key or all for the configured agent
${accountPlatform ? "  irontrellis-hook choose --status [--dir <path>] [--json]   inspect Claude Code installation files"
    : process.platform === "win32" ? `  irontrellis-hook choose --status [--dir <path>] [--json]   inspect the project
  irontrellis-hook choose (--decline | --use-hook | --reset) [--dir <path>]
  irontrellis-hook choose (1 | 2 | 3) [--dir <path>]   1 declines, 2 prepares the project, 3 selects the direct hook`
    : `  irontrellis-hook choose --status | --decline | --use-hook | --reset   this project's Claude Code install route (plugin or hook)
  irontrellis-hook choose 1 | 2 | 3                the notice's choices: 1 = --decline, 2 = init --agent claude-code (the plugin route), 3 = --use-hook`}
  irontrellis-hook statusline [--dir <path>]       ${accountPlatform ? "recorded Claude Code route and fail-open setting (--dir, input JSON, then cwd)" : "show the Claude Code status for this project"}
${accountPlatform ? "  init prepares a project only. Use install to approve the runtime and hook settings."
    : process.platform === "win32" ? "  irontrellis-hook pin-runtime                     save the plugin runtime pin only"
    : "  irontrellis-hook pin-runtime                     record this node and launcher for the IronTrellis plugin (init does it too)"}
${accountPlatform ? "  irontrellis-hook daemon [--socket <path>]        experimental, off by default. Host installation uses the ordinary hook."
    : process.platform === "win32" ? "  On Windows, use the direct hook. The Claude Code plugin is unsupported, even after choose 2 or pin-runtime."
    : "  irontrellis-hook plugin claude-code <event>      the IronTrellis plugin's entry point in Claude Code (reads the event JSON from stdin)"}

agents:  ${PROTOCOL_IDS.join(", ")}
events:  claude-code: SessionStart PreToolUse Stop SessionEnd
         codex:       SessionStart PreToolUse Stop SessionEnd
         cursor:      sessionStart beforeShellExecution beforeMCPExecution preToolUse stop sessionEnd

init options:
  --agent <a>          host (default claude-code); also the agent id unless --agent-id is given
  --dir <path>         existing project directory (default the working directory)
  --history <path>     history file, absolute or relative to the project
                       default ~/.irontrellis/projects/<sha256(project)[0:16]>/history.jsonl
                       IRONTRELLIS_HOME overrides ~/.irontrellis for init
  --owner <id>         principal id (default principal:owner)
  --controller <id>    controller id (default controller:irontrellis-hook)
  --agent-id <id>      the agent as recorded in the history
  --role <id>          role to appoint the agent to (default role:coding-agent)
  --connector-name <n> name for the hook's own agent, hooks:<n>, which stays in the history for good
                       default this computer's name; 1 to 64 characters from a-z, 0-9, . and -
                       give the same name when you run init again on the same history
  --allow <a,b>        grant up to ${MAX_GRANT_ACTIONS} distinct actions on repo:<project> now (none by default)
  --expires <t>        expiry of that grant: ms, ISO-8601 or +7d (default +30d)
  --i-understand-same-user-risk
                       required with --allow run-shell: on one OS user, run-shell can read the owner key,
                       so a run-shell grant is equivalent to owner authority
                       On Linux, Codex 0.179.0 sent no hook event for later input to a running command.
  --renew-connector <connector agent> --history <absolute path> --history-id <verified ID>
                       owner only, after loss of a connector key. Fences a current connector
                       session before admission. Keep hosts closed. No policy or grant changes.
  --force              rewrite an existing irontrellis-hook.json
  --verbose            print every step and the full warnings${accountPlatform ? "" : " (also for choose 2)"}; by default, a few lines with each
                       warning in one sentence (irontrellis doctor explains them)
install options:
${accountPlatform ? `  --scope project      use --dir to name the prepared project
  --scope user         use --account-policy to name your policy file outside all projects
                       one handler per host and physical project, including user installations
  --plugin             review the Claude Code plugin for the selected scope
                       both scopes require the same plugin, runtime pin and launch command
                       check any enablement warning before confirming
  --fail-open          defer eligible errors only for this installation after verification
  --no-fail-open       refuse on errors for the selected entry (default on new entries)
                       to keep fail-open on reinstall, match the host, route and scope,
                       policy path and digest, history path and history ID
                       project scope also requires the same directory path and identity
  --record-only        with --no-fail-open, turn off fail-open for the recorded entry
                       use the exact recorded absolute path, even if the project moved
                       use --remove separately to withdraw an installation
  --remove             use the exact recorded absolute path and route to remove one entry
                       if the project is missing or its device or inode differs,
                       remove only the account record and leave project settings alone
                       the check cannot detect inode reuse on the same device
                       --client selects an existing client for removal only
                       disable the plugin in Claude Code before removing its last policy
  --dry-run            preview the proposed settings and account record (the default)
  --write              review and type the confirmation in your own terminal outside the host
                       Upgrading means reinstalling.` :
`  --dir <path>         project directory (default the working directory)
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
  --allow-disabled     install although the settings switch every hook off ("disableAllHooks": true); refused otherwise`}
  --json               machine output
`;

const readBytes = (stream: Readable): Promise<Buffer> => new Promise((resolveBytes, reject) => {
  const chunks: Buffer[] = [];
  stream.on("data", (chunk: Buffer | string) => chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk));
  stream.on("end", () => resolveBytes(Buffer.concat(chunks)));
  stream.on("error", reject);
});
const readAll = async (stream: Readable) => (await readBytes(stream)).toString("utf8");

/** Account hooks select a policy from the current working directory.
 * Claude Code's project_dir is the launch directory, which may differ. */
export function statusDirectory(input: unknown): string | undefined {
  if (input === null || typeof input !== "object") return;
  const { workspace, cwd } = input as Record<string, unknown>;
  const paths = workspace !== null && typeof workspace === "object" ? workspace as Record<string, unknown> : undefined;
  const choices = accountPlatform ? [paths?.current_dir, cwd, paths?.project_dir] : [paths?.project_dir, cwd];
  return choices.find((path): path is string => typeof path === "string" && path !== "");
}

async function accountPayload(stream: Readable): Promise<Readonly<Record<string, unknown>> | AccountInputError> {
  // Keep refusal rendering and recording in runAccountHook. Never carry parser text or input bytes.
  let bytes: Buffer, text: string, value: unknown;
  try { bytes = await readBytes(stream); }
  catch { return new AccountInputError("INPUT_UNREADABLE"); }
  try { text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes); }
  catch { return new AccountInputError("INPUT_NOT_UTF8"); }
  try { value = JSON.parse(text); }
  catch { return new AccountInputError("INPUT_NOT_JSON"); }
  if (value === null || typeof value !== "object" || Array.isArray(value)) return new AccountInputError("INPUT_NOT_OBJECT");
  return value as Record<string, unknown>;
}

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

// Installation checks the exact physical path. Preserve the history
// selected by the startup plan and flag a spelling mismatch to the operator.
function historySpellingNotice(history: string): string | undefined {
  try {
    if (realpathSync.native(history) === history) return undefined;
  } catch {
    return "Check the history path in irontrellis-hook.json before installing. Its physical path could not be verified.";
  }
  return "Before installing, correct the history path in irontrellis-hook.json to match the absolute path on disk, including capitalization. Keep the same history file and history ID.";
}

// Keep the selected project in the PowerShell command, including when
// init ran from another directory. A plugin preference is not activation.
export function windowsInitGuidance(agent: Protocol["id"], project: string, pluginSelected: boolean) {
  const preview = `irontrellis-hook install ${agent} --dir ${powershellQuote(project)} --dry-run`;
  const notice = agent === "claude-code" && pluginSelected
    ? "The plugin route is not supported on Windows. Disable the plugin in Claude Code before installing the direct hook."
    : undefined;
  return { preview, notice };
}

// Name the project whose choice was saved. The caller may be elsewhere.
export function windowsChoiceGuidance(choice: "declined" | "use-hook", project: string, file: string): string {
  const path = powershellQuote(project);
  if (choice === "declined") {
    return `IronTrellis was declined for ${project} (recorded in ${file}).\n` +
      `To reset this choice in PowerShell, run irontrellis-hook choose --reset --dir ${path}\n`;
  }
  return `The direct hook was chosen for ${project} (recorded in ${file}).\n` +
    "Disable the Claude Code plugin if enabled. In PowerShell, prepare the project and preview installation.\n" +
    `  irontrellis-hook init --agent claude-code --dir ${path}\n` +
    `  ${windowsInitGuidance("claude-code", project, false).preview}\n` +
    "After review, replace --dry-run with --write on the install command.\n";
}

// choose 2 takes no option of init's: name the command that does. Its line stands under the names, before the history is written.
export const windowsConnectorGuidance = (project: string): string =>
  `choose 2 cannot set the connector's name. For a project that is not set up yet, run in PowerShell: irontrellis-hook init --agent claude-code --dir ${powershellQuote(project)} --connector-name <name>`;

/** What init leaves in the history for good, by its exact names. */
export function staysText(names: LastingNames): string {
  // Quoted and escaped: a path may hold a line break or a character that reorders the line.
  const q = (text: string): string => JSON.stringify(text).replace(/[\x7f-\x9f\p{Cf}\p{Zl}\p{Zp}]/gu, c => "\\u{" + c.codePointAt(0)!.toString(16) + "}");
  return `These names stay in the history for good; no command changes or removes them later: owner ${q(names.owner)}, controller ${q(names.controller)}, ` +
    `agent ${q(names.agent)}, role ${q(names.role)}, connector ${q(names.connector)}. ` +
    (names.connectorNameFrom === "computer" ? "The connector's name is made from this computer's name (for a new history, --connector-name sets another). " : "") +
    (names.grantResource === null ? "init records no project path without --allow; a later grant or a refused call can add it."
      : `The grant adds the project path: ${q(names.grantResource)}.`);
}

async function initCommand(o: ReturnType<typeof parse>, io: CliIo, now: () => number, chosen: boolean): Promise<number> {
  const out = (text: string): void => { io.stdout.write(text); };
  const err = (text: string): void => { io.stderr.write(text.endsWith("\n") ? text : `${text}\n`); };
  const protocol = protocolFor(str(o, "agent") ?? "claude-code");
  if (protocol === undefined) throw new HookError(`--agent must be one of ${PROTOCOL_IDS.join(", ")}`);
  const allow = (str(o, "allow") ?? "").split(",").map((a) => a.trim()).filter((a) => a.length > 0);
  const home = io.env.HOME !== undefined && io.env.HOME !== "" ? io.env.HOME : homedir();
  const short = (p: string): string => homeShort(p, home), word = (p: string): string => shellPath(p, home);
  const directory = resolve(io.cwd, str(o, "dir") ?? ".");
  if (protocol.id === "codex" && allow.includes("run-shell")) {
    err("WARNING: On Linux, Codex 0.179.0 sent no hook event for later input to a running command. Omit run-shell if you need that input checked.");
  }
  let copy: string | undefined;
  const result = await init({
    protocol, project: directory, history: str(o, "history"), stateHome: defaultStateHome(io.env), owner: str(o, "owner"), controller: str(o, "controller"),
    agentId: str(o, "agent-id"), roleId: str(o, "role"), connectorName: str(o, "connector-name"), allow, expiresAt: expiryTime(str(o, "expires") ?? "+30d", now()), force: flag(o, "force"),
    acceptSameUserRisk: flag(o, "i-understand-same-user-risk"), now, showPath: short,
    beforeRewrite: file => err(`If setup succeeds, --force will replace ${JSON.stringify(file)}.` + (accountPlatform
      ? " If the new contents differ from an approved project policy, that installation refuses calls until you review and approve it again."
      : "") + (protocol.id === "claude-code"
      ? ` The new file has this release's default rules, which differ from those of earlier releases. IronTrellis no longer asks before these tools and leaves them to Claude Code's own permissions: ${ADDED_READ_ONLY.join(", ")}. ReadMcpResourceTool now needs a call-mcp grant for its server.`
      : "")),
    afterRewrite: done => { copy = done.copy; },
    // In every mode, and with or without a terminal: printed, never asked.
    beforeHistoryWrite: names => err(staysText(names) + (chosen && process.platform === "win32" ? `\n${windowsConnectorGuidance(directory)}` : "")),
  }).catch((error: unknown) => {
    if (copy !== undefined) err(`init failed after it had replaced the settings file. The old file, with your own rules, is kept at ${short(copy)}.`);
    throw error;
  });
  const project = result.config.project;
  const pluginSelected = chosen || (protocol.id === "claude-code" && pluginEnabled(project, io.env) &&
    (accountPlatform || readChoices(io.env).projects[project]?.choice !== "use-hook"));
  const windows = process.platform === "win32" ? windowsInitGuidance(protocol.id, project, pluginSelected) : undefined;
  const onPlugin = pluginSelected && !windows;
  // choose 2 already reports the Windows warning after a successful init.
  const notice = accountPlatform ? historySpellingNotice(result.history) : chosen ? undefined : windows?.notice;
  const warnings = notice ? [...result.warnings, notice] : result.warnings;
  const notes = notice ? [...result.notes, notice] : result.notes;
  const installPreview = `irontrellis-hook install ${protocol.id}${onPlugin ? " --plugin" : ""} --scope project --dir ${shellQuote(project)}`;
  const publish = publishable(result.history);
  const lost = result.replacedSettings;
  const replaced = lost === undefined ? undefined : `Your own rules in this project were replaced by the defaults: ${lost.settings.join(", ")}. The old file is kept at ${short(lost.copy)}. ` +
    (lost.otherHistory ? "Copy only your rules from it, not the whole file: it names the old history." : "Copy only your rules from it.") +
    (accountPlatform ? " An installation that approved the old rules refuses calls until you review and approve the new file." : "");
  const verbose = flag(o, "verbose");
  const unsigned = (): number => { if (result.signaturePending) err(`\n${unsignedHeadText(result.history, result.signaturePending === "this run")}`); return result.signaturePending ? 4 : 0; };
  // The warnings go to stderr, so they are seen even with --json.
  if (flag(o, "json") || verbose) err(`\n${warnings.join("\n\n")}\n`);
  if (flag(o, "json") && replaced !== undefined) err(replaced);
  if (flag(o, "json")) {
    const guidance = accountPlatform ? { installationRequired: true, installPreview } : { pluginRoute: pluginSelected };
    out(`${JSON.stringify({ configFile: result.configFile, history: result.history, stateDir: result.stateDir, ownerKey: result.ownerKey, created: result.created, steps: result.steps, grant: result.grant ?? null, gitignores: result.gitignores, staysInHistory: result.staysInHistory, ...(result.signaturePending ? { signaturePending: true } : {}), ...(lost === undefined ? {} : { replacedSettings: lost }), warnings, notes, ...guidance, publish }, null, 2)}\n`);
    return unsigned();
  }
  const inside = initStateRoot(project, directory, result.stateDir) !== undefined;
  const newSession = "Start a new Claude Code session in this project: the guard admits a session when it starts.";
  if (verbose) {
    out(`irontrellis-hook init (${protocol.name})\n${result.steps.map((s) => `  ${s}\n`).join("")}`);
    out(`state: ${result.stateDir} holds the history, the owner key, session keys and handovers (${process.platform === "win32" ? "the folder's access list decides who can read them" : "0700/0600"})${inside ? "" : ". It is outside the project. Check that version control excludes it and back it up separately."}\n`);
  } else {
    out(`${accountPlatform || windows ? `Prepared ${short(project)} for ${protocol.name}. Run install before using the hooks.`
      : chosen ? `IronTrellis is set up here (the plugin route). ${newSession}`
      : onPlugin ? `IronTrellis is set up here, and you're on the plugin route: the IronTrellis plugin is enabled, so no hook install is needed. ${newSession}`
      : `IronTrellis is set up for ${short(project)} (${protocol.name}).`}\n`);
    out(`Its history and keys are in ${short(result.stateDir)}${process.platform === "win32" ? "\\" : "/"}${inside ? ", inside the project" : ", outside the project: back that folder up separately"}.\n`);
    // The warnings stay, one sentence each (stderr, as above); doctor explains them.
    err(`\nWarnings (irontrellis doctor ${word(result.history)} explains them; --verbose shows every note):\n${notes.map((n) => `  - ${n}`).join("\n")}\n`);
  }
  if (replaced !== undefined) err(`\n${replaced}`);
  // On account platforms the enabled plugin is a suggestion only.
  const next = [
    ...(accountPlatform ? [`  ${installPreview}`, "  # Review the preview, then repeat with --write in your own terminal."]
      : windows ? [`  ${windows.preview}`, "  # Review the preview, then replace --dry-run with --write."]
      : onPlugin ? [] : [`  irontrellis-hook install ${protocol.id} --write        # add the hooks to ${protocol.install("irontrellis-hook").path}`]),
  ];
  if (result.grant === undefined) {
    const resource = `repo:${project}`;
    // Quoting keeps spaces intact, but the CLI still sees a separate --name as an option.
    const agent = result.config.agentId;
    const recipient = agent.startsWith("--") ? printedWord(`--to=${agent}`) : `--to ${printedWord(agent)}`;
    next.push(singleGrantResource(resource)
      ? `  irontrellis --history ${word(result.history)} grant <id> ${recipient} --actions write-file --resources ${printedWord(resource)} --expires ${printedWord("+7d")}`
      : "  # No grant command shown. This project path cannot be given as one exact resource with --resources. Choose a distinct resource in the policy and review it before granting access.");
  }
  // MR-458 (c)4: on Windows the printed commands are quoted for PowerShell, and the heading says so.
  const shellNote = process.platform === "win32" ? " (PowerShell)" : "";
  if (next.length > 0) out(`${verbose ? "" : "\n"}next${shellNote}:\n${next.map((line) => `${line}\n`).join("")}`);
  out(`\nPublish these where readers can check them independently of this file:\n  history id  ${publish.historyId}\n${publish.ownerKeys.map((k) => `  owner key   ${k}\n`).join("")}`);
  out(`A reader checks them with${shellNote}: irontrellis --history ${word(result.history)} verify --expect-history-id ${publish.historyId}${publish.ownerKeys.map((k) => ` --expect-owner-key ${k}`).join("")}\n`);
  if (!accountPlatform && verbose && onPlugin) out(`${chosen ? "IronTrellis is set up here (the plugin route)." : "You're on the plugin route: the IronTrellis plugin is enabled here, so no hook install is needed."} ${newSession}\n`);
  return unsigned();
}

/** The start step's plan (start-plan.ts), exported here too for the tests that call it with the command graph loaded. */
export { hookHeapRaisePlan } from "./start-plan.ts";

export async function main(argv: readonly string[], io: CliIo): Promise<number> {
  const o = parse(argv);
  const now = io.now ?? (() => Date.now());
  // Q1 (Astra 20261213T074423Z): the route value is passed on as it came. A missing value is never read as "direct" here: the
  // hook tells a launcher's lost value from an in-process caller (hook.ts sessionWait).
  const hookIo: HookIo = { env: io.env, cwd: io.cwd, now, ...(io.route === undefined ? {} : { route: io.route }) };
  const [first, second] = o.positionals;
  const out = (text: string): void => { io.stdout.write(text); };
  const err = (text: string): void => { io.stderr.write(text.endsWith("\n") ? text : `${text}\n`); };
  // A usage error writes no settings or operator record. Never print an
  // option value here, since it may contain a command or a private path.
  const usage = (why: string): number => {
    err(`irontrellis-hook: usage error: ${why}. No settings were changed. See irontrellis-hook --help.`);
    if (accountPlatform && first === "install") {
      const options = " [--fail-open|--no-fail-open [--record-only]] [--dry-run|--write] [--json]";
      err("irontrellis-hook install <agent> [--plugin] --scope project --dir <project>" + options);
      err("irontrellis-hook install <agent> [--plugin] --scope user --account-policy <file>" + options);
      err("irontrellis-hook install <agent> --remove [--plugin|--client] --scope project --dir <absolute-path> [--dry-run|--write] [--json]");
      err("irontrellis-hook install <agent> --remove [--plugin|--client] --scope user --account-policy <absolute-file> [--dry-run|--write] [--json]");
    }
    return 1;
  };
  // Route host commands before applying the operator option grammar.
  // No prior installation can fall through to legacy project discovery.
  if (accountPlatform && (first === "plugin" || protocolFor(first ?? "") !== undefined)) {
    const plugin = first === "plugin";
    const protocol = protocolFor((plugin ? second : first) ?? "");
    const event = plugin ? o.positionals[2] : second;
    if (!protocol || !event || !protocol.events.includes(event)) {
      // Leave malformed tool commands to the host writer's usage rule.
      if (protocol?.toolEvents.some(word => argv.includes(word))) {
        const reply = protocol.replyError(ACCOUNT_REFUSAL, true);
        if (reply.stdout) out(reply.stdout);
        err(reply.stderr);
        return reply.exitCode;
      }
      return usage("expected a supported agent and event");
    }
    const emit = (reply: { stdout: string; stderr: string; exitCode: number }): number => {
      if (reply.stdout) out(reply.stdout);
      if (reply.stderr) err(reply.stderr);
      return reply.exitCode;
    };
    const form = accountLaunchForm(argv);
    if (!form || form.host !== protocol.id || form.event !== event) {
      const tool = protocol.toolEvents.includes(event);
      return emit(protocol.replyError(unverifiedEntryMessage(argv, tool), tool));
    }
    const foreign = foreignParent();
    if (foreign) return emit(await refuseForeign(protocol, event, foreign));
    return emit(await runAccountHook(protocol, event, argv, await accountPayload(io.stdin), hookIo));
  }
  const problem = configurationProblem(o);
  if (problem) {
    // In-process callers must also refuse a malformed tool line. The
    // launcher handles the same case before loading the command graph.
    if (argv[0] !== "session" && !COMMAND_GRAMMAR.has(argv[0] ?? "")) {
      for (const host of PROTOCOL_IDS) {
        const index = argv.indexOf(host);
        const protocol = protocolFor(host)!;
        if (index < 0 || !protocol.toolEvents.some(event => argv.includes(event, index + 1))) continue;
        const advice = host === "cursor" ? " Run irontrellis doctor before retrying."
          : " Next: Have the operator run irontrellis doctor in their own terminal, then make the call again.";
        const reply = protocol.replyError("IronTrellis: the hook ended before an answer. The call is refused. [HOOK_NO_ANSWER] No settings were changed." + advice, true);
        if (reply.stdout) out(reply.stdout);
        err(reply.stderr);
        return 2;
      }
    }
    return usage(problem);
  }
  // `--version` alone has no positional: check it before the usage fallback, or it prints the usage and exits 1.
  // Beside another argument they may be a value that a script passes on, and exit 0 would read as the command's own answer.
  if ((flag(o, "help") || flag(o, "version")) && (o.flags.size > 1 || o.positionals.length > (flag(o, "version") ? 0 : first === "session" ? 2 : 1))) {
    err(USAGE + "\nnothing was done: --help and --version stand alone.");
    return 2;
  }
  if (!flag(o, "help") && (flag(o, "version") || first === "version")) { out(`${VERSION}\n`); return 0; }
  if (first === undefined || flag(o, "help") || first === "help") { out(USAGE); return first === undefined && !flag(o, "help") ? 1 : 0; }
  if (first === "init" && str(o, "renew-connector")) {
    // No generic failure record on the history, including when the owner key is absent.
    let announced = false;
    try {
      const { renewConnector } = await import("./connector-renewal.ts");
      const result = await renewConnector({ agent: str(o, "renew-connector")!, history: str(o, "history")!,
        historyId: str(o, "history-id")! }, now, async message => {
        await new Promise<void>((done, fail) => io.stderr.write(message + "\n", error => error ? fail(error) : done()));
        announced = true;
      });
      out(flag(o, "json") ? JSON.stringify(result) + "\n" :
        (result.renewed ? "Connector session admitted. Verify the history and new head before reopening the host." :
          "The current connector key matches its session. No renewal needed.") + "\n");
      if (result.signaturePending) err((result.renewed ? "" : "No connector renewal was needed. ") + unsignedHeadText(str(o, "history")!, result.renewed));
      return result.signaturePending ? 4 : 0;
    } catch (error) {
      const code = hookFailure(error).code;
      const signing = code === "KEY_UNAVAILABLE" ? "The owner key was unavailable. " :
        code === "SIGNER_FAILED" ? "The owner signer could not complete a signature or head attestation. " : "";
      err(announced ? signing + "Connector renewal was not confirmed. The epoch or session may have changed. Keep hosts closed and verify the history, pinned head and connector key before retrying." +
        ((error as { signaturePending?: unknown }).signaturePending ? "\n" + unsignedHeadText(str(o, "history")!, true) + "\nThen run the renewal again." : "") :
        error instanceof HookError ? error.message : signing + "Cannot verify the connector history, owner key or current session. Check the absolute path and history ID.");
      return 1;
    }
  }
  // Keep previews, status and obsolete choices out of the generic error
  // handler below. Even a command failure record would be a write.
  if (accountPlatform && (first === "install" || first === "choose" || first === "pin-runtime")) {
    if (first === "pin-runtime" || (first === "choose" && !flag(o, "status"))) {
      err("No pin or choice was written. " + (second === "2" ? "Prepare a new project with irontrellis-hook init if needed. " : "") +
        "Use irontrellis-hook install claude-code --plugin with an explicit scope in your own terminal. " +
        "Use choose --status to inspect the recorded scope.");
      return 1;
    }
    let message = (_error: unknown) => "Cannot review the installation. Check the installed package and account settings.";
    try {
      const operator = await import("./guard-account-publish.ts");
      message = operator.installMessage;
      if (first === "choose") {
        const project = canonicalProject(resolve(io.cwd, str(o, "dir") ?? "."));
        const choices = readChoices(io.env);
        const legacyChoice = choices.corrupt ? "unreadable" : choices.projects[project]?.choice ?? "none";
        const status = operator.claudeInstallStatus(project);
        const route = status.recorded?.route ?? (pluginEnabled(project, io.env) ? "plugin" : "hook");
        const scope = status.recorded?.scope ?? "project";
        const preview = route === "client" ? "Review the client installation with the operator." :
          "irontrellis-hook install claude-code" + (route === "plugin" ? " --plugin" : "") +
          (scope === "user" ? " --scope user --account-policy <file>" : " --scope project --dir <project>");
        const recorded = status.recorded ? `${route} (${scope}), fail-open ${status.recorded.failOpen ? "ENABLED" : "off"}` : "none verified";
        const warning = "managedHooksWarning" in status ? status.managedHooksWarning + "\n" : "";
        out(flag(o, "json") ? JSON.stringify({ legacyChoice, ...status, activation: "unchecked", preview }, null, 2) + "\n" :
          `Legacy preference: ${legacyChoice}\nRecorded route: ${recorded}\nInstallation files: ${status.files}\n` +
          `${warning}Host activation was not checked.\n${preview}\n`);
        return 0;
      }
      const write = flag(o, "write");
      if (flag(o, "break-stale-lock")) {
        out(await operator.breakStaleInstallLock(write) + "\n");
        return 0;
      }
      const protocol = protocolFor(second ?? "");
      if (!protocol) return usage("install needs an agent");
      const route = flag(o, "plugin") ? "plugin" : "hook";
      const writeStep = flag(o, "dry-run") ? "Replace --dry-run with --write" : "Repeat with --write";
      if (flag(o, "remove")) {
        const scope = str(o, "scope") === "user" ? "user" : "project";
        const location = str(o, scope === "user" ? "account-policy" : "dir")!;
        const result = await operator.removeAccountEntry({ host: protocol.id,
          route: flag(o, "client") ? "client" : route, scope, location }, write, flag(o, "json"));
        out(result.text + "\n");
        if (!flag(o, "json") && !result.written)
          err(`Preview only. Check the entry and paths, then ${writeStep.toLowerCase()} in your own terminal to remove it.`);
        return 0;
      }
      if (flag(o, "record-only")) {
        const scope = str(o, "scope") === "user" ? "user" : "project";
        const location = str(o, scope === "user" ? "account-policy" : "dir")!;
        const review = await operator.revokeFailOpen({ host: protocol.id, route, scope, location }, write, flag(o, "json"));
        out(review.text + "\n");
        if (!flag(o, "json") && review.changed && !review.written)
          err(`Preview only. ${writeStep} in your own terminal to turn off fail-open for this entry.`);
        return 0;
      }
      const scope = str(o, "scope") === "user" ?
        { scope: "user" as const, policy: resolve(io.cwd, str(o, "account-policy")!) } :
        { scope: "project" as const, directory: resolve(io.cwd, str(o, "dir")!) };
      const approval = flag(o, "fail-open") ? { failOpen: true } :
        flag(o, "no-fail-open") ? { failOpen: false } : {};
      const result = await operator.installAccount({ host: protocol.id, route, ...approval, ...scope }, write, flag(o, "json"));
      if (result.written) {
        const held = flag(o, "json") ? undefined : heldSessionText(scope.scope === "user" ? scope.policy : join(scope.directory, CONFIG_FILE), now());
        out(flag(o, "json") ? JSON.stringify(result) + "\n" : "Installation saved. Check host activation before relying on the hooks.\n" + (held === undefined ? "" : held + "\n"));
      } else {
        out(result.preview + "\n");
        if (!flag(o, "json")) err(`Preview only. Review these settings, then ${writeStep.toLowerCase()} in your own terminal.`);
      }
      return 0;
    } catch (error) {
      err(message(error));
      return 1;
    }
  }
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
        err(daemon.shutdown());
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
        let toolInput: unknown;
        try { toolInput = input === undefined ? {} : JSON.parse(input); }
        catch { return usage("--input needs a JSON object"); }
        if (!toolInput || typeof toolInput !== "object" || Array.isArray(toolInput)) return usage("--input needs a JSON object");
        const selected = loadConfig(io.env, resolve(io.cwd, str(o, "dir") ?? "."));
        // Keep the selected configuration and history. Only this diagnostic uses the on-disk project spelling.
        const project = accountPlatform ? realpathSync.native(selected.project) : selected.project;
        const config = project === selected.project ? selected : { ...selected, project };
        const owner = openOwner(config, now);
        if (accountPlatform && project !== dirname(selected.path)) {
          const display = project.replace(/[\p{Cc}\p{Zl}\p{Zp}]/gu, ch => `\\u${ch.charCodeAt(0).toString(16).padStart(4, "0")}`);
          err(`checked as ${display}`);
        }
        if (config.protocol !== undefined && config.protocol !== protocol.id) {
          err(`Local check for ${protocol.id} uses a configuration that names ${config.protocol}. Review --dir and IRONTRELLIS_HOOK_CONFIG.`);
        }
        // This local query uses the selected policy without a host session.
        const decision = decideTool(owner, config, {
          kind: "tool", sessionId: "check", cwd: config.project, toolName: tool, toolInput: toolInput as Record<string, unknown>,
          toolUseId: undefined, canAsk: true, mcpServer: undefined, deferTo: undefined,
        }, now(), { checkSession: false });
        out(flag(o, "json") ? `${JSON.stringify(decision)}\n` : `${decision.verdict.toUpperCase()}  ${decision.reason}\n`);
        return decision.verdict === "deny" ? 2 : 0;
      }
      case "session": {
        const config = loadConfig(io.env, resolve(io.cwd, str(o, "dir") ?? ".")), problems: SessionKeyProblem[] = [];
        // A record that could not be checked may hold a key: it is named, and the command does not end as if all were well.
        const sayProblems = (): void => {
          if (problems.length > 0) err(`These could not be checked or released, so a session key may still be held:\n${problems.map((p) => `  ${JSON.stringify(p.path)}: ${p.why}\n`).join("")}Restore access to them, or remove a damaged record yourself. Then run this command again.`);
        };
        if (second === "list") {
          const entries = listSessions(config, now(), problems);
          sayProblems();
          if (flag(o, "json")) { out(`${JSON.stringify(entries, null, 2)}\n`); return problems.length > 0 ? 1 : 0; }
          out(entries.length === 0 ? problems.length > 0 ? "" : `no session keys held for ${config.agentId}\n` : entries.map((e) => `${e.released ? "released" : e.current ? "live    " : "stale   "}  ${e.hostSessionId ? sessionReleaseArgument(e.hostSessionId) : "?"}  ${e.sessionId}  ${e.keyFile}\n`).join(""));
          return problems.length > 0 ? 1 : 0;
        }
        if (second === "release") {
          const host = o.positionals[2];
          if (host === undefined && !flag(o, "all")) throw new HookError("session release needs a host session id or --all");
          const released = releaseSessions(config, host, now(), problems);
          sayProblems();
          out(released.length === 0 ? "nothing released\n" : released.map((e) => `released ${e.hostSessionId ?? "?"} (${e.sessionId})\n`).join(""));
          return released.length === 0 || problems.length > 0 ? 1 : 0;
        }
        throw new HookError("session needs list or release");
      }
      case "pin-runtime": {
        const pin = pinRuntime(defaultStateHome(io.env), io.env);
        if (process.platform === "win32") out(`Plugin runtime pin saved to ${pin.file}. The plugin is unsupported on Windows. Use the direct hook.\n`);
        else out(`plugin runtime ${pin.file} written: the IronTrellis plugin runs ${pin.node} ${pin.launcher}\n`);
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
          const noShell = pluginShellWarning(io.env, dir === undefined ? undefined : resolve(io.cwd, dir));
          if (code === 0 && noShell !== undefined) err(`WARNING: ${noShell}${dir === undefined ? "." : ""}`);
          return code;
        }
        const status = routeStatus(io.env, resolve(io.cwd, str(o, "dir") ?? "."));
        const asked = str(o, "dir");
        if (asked !== undefined && canonicalProject(resolve(io.cwd, asked)) !== status.project) {
          throw new HookError(`choose: --dir names ${resolve(io.cwd, asked)}, but CLAUDE_PROJECT_DIR names ${status.project}. No choice was changed. Clear CLAUDE_PROJECT_DIR in this terminal, or leave --dir out`);
        }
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
          ...((s.state === "plugin" || s.state === "both" || s.pluginEnabled) && pluginShellWarning(io.env) !== undefined ? [`warning: ${pluginShellWarning(io.env, str(o, "dir") === undefined ? undefined : s.project)}`] : []),
        ].join("\n");
        if (picks[0] === "status") { out(flag(o, "json") ? `${JSON.stringify(status, null, 2)}\n` : `${describeStatus(status)}\n`); return 0; }
        if (picks[0] === "reset") { const file = writeChoice(io.env, status.project, undefined, now()); out(`no route choice for ${status.project} (${file})\n`); return 0; }
        // A choice is for an unconfigured project only: with a config or a verified hook route the guard runs whatever is stored.
        if (status.state === "plugin" || status.state === "hook" || status.state === "both") {
          err(`irontrellis-hook choose: ${status.project} is set up (${status.state}); a choice applies only to a project without IronTrellis`);
          return 1;
        }
        const choice = picks[0] === "decline" ? "declined" : "use-hook";
        const file = writeChoice(io.env, status.project, choice, now());
        if (process.platform === "win32") {
          out(windowsChoiceGuidance(choice, status.project, file));
          return 0;
        }
        out(picks[0] === "decline"
          ? `IronTrellis is off for ${status.project} (recorded in ${file}); the plugin stays silent here. Undo: irontrellis-hook choose --reset\n`
          : `the hook route is chosen for ${status.project} (recorded in ${file}); finish it:\n  irontrellis-hook init --agent claude-code\n  irontrellis-hook install claude-code --write\n`);
        return 0;
      }
      case "statusline": {
        // The operator's explicit directory takes precedence over session metadata.
        let dir = str(o, "dir"), session: string | undefined;
        try {
          const text = (io.stdin as { isTTY?: boolean }).isTTY === true ? "" : await readAll(io.stdin);
          const doc: unknown = text.trim() === "" ? undefined : JSON.parse(text);
          dir ??= statusDirectory(doc);
          const id = doc !== null && typeof doc === "object" ? (doc as Record<string, unknown>).session_id : undefined;
          if (typeof id === "string" && id !== "") session = id;
        } catch { /* no session JSON: the working directory's project */ }
        if (accountPlatform) {
          try {
            const { readAccount, recordedClaudeEntry } = await import("./guard-account-reader.ts");
            const row = recordedClaudeEntry(readAccount(), resolve(io.cwd, dir ?? "."));
            out(row ? `IronTrellis: recorded ${row.route} (${row.scope}), fail-open ${row.selectors.failOpen ? "ENABLED" : "off"}, session unchecked\n` :
              "IronTrellis: no matching installation\n");
          } catch { out("IronTrellis: installation unverified\n"); }
          return 0;
        }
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
        if (second !== "claude-code" || event === undefined || !protocol.events.includes(event)) return usage("expected plugin claude-code and a supported event");
        const emit = (reply: { stdout: string; stderr: string; exitCode: number }): number => { if (reply.stdout !== "") out(reply.stdout); if (reply.stderr !== "") err(reply.stderr); return reply.exitCode; };
        const foreignHere = foreignAccountLaunch(io.env) ?? foreignParent();
        if (foreignHere !== undefined) return emit(await refuseForeign(protocol, event, foreignHere));
        let payload: Record<string, unknown> = {};
        try {
          const text = await readAll(io.stdin), parsed: unknown = text.trim() === "" ? {} : JSON.parse(text);
          if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) payload = parsed as Record<string, unknown>;
          else throw new HookError("stdin must be a JSON object");
        } catch (error) {
          // On account platforms unreadable input cannot establish the
          // event directory. Never let a working-directory lookup waive it.
          let guardedHere: boolean;
          try { guardedHere = accountPlatform || routeStatus(io.env, io.cwd).state === "plugin"; } catch { guardedHere = true; }
          if (!guardedHere) return 0;
          // f22 step 5 (G9): the reply names its code and next step; the parser's own text is not shown.
          const unread = new HookError(`stdin is not a JSON object (${event})`, "HOOK_INPUT_INVALID"), toolEvent = protocol.toolEvents.includes(event), failOpen = failOpenForRoute(io.env, io.cwd);
          const reply = replyFailure(protocol, hookFailureText(unread), toolEvent, failOpen);
          if (toolEvent) await handOver(reply); // item 17 L4
          persistFailure({ operation: eventKindOf(protocol, event) }, unread, "malformed-input", toolEvent && failOpen); // f25 P3: after the reply is built
          return emit(reply);
        }
        // `via: "plugin"`: this guard runs for the plugin, not for a settings hook (the both-routes warning is the hook's to give).
        return emit(await pluginEvent(event, payload, { env: io.env, cwd: io.cwd, now }, (config, project) => runHook(protocol, event, payload, { ...hookIo, env: { ...io.env, [CONFIG_ENV]: config, CLAUDE_PROJECT_DIR: project }, via: "plugin" })));
      }
      default: {
        const protocol = protocolFor(first);
        if (protocol === undefined) { err(`irontrellis-hook: unknown command or agent "${first}" (agents: ${PROTOCOL_IDS.join(", ")})\n${USAGE}`); return 1; }
        if (second === undefined || !protocol.events.includes(second)) return usage(`${protocol.name} event must be one of ${protocol.events.join(", ")}`);
        const emit = (reply: { stdout: string; stderr: string; exitCode: number }): number => {
          if (reply.stdout !== "") out(reply.stdout);
          if (reply.stderr !== "") err(reply.stderr);
          return reply.exitCode;
        };
        // Only legacy platforms may consult a project error policy here.
        const isToolEvent = protocol.toolEvents.includes(second);
        // MR-487 (3): started as another account: refused before stdin is read (an unreadable event never fails open here).
        const foreignHere = foreignAccountLaunch(io.env) ?? foreignParent();
        if (foreignHere !== undefined) return emit(await refuseForeign(protocol, second, foreignHere));
        // f22 step 5 (G9): the reply to the agent names its code and next step (hookFailureText).
        const unreadable = async (message: string, error: unknown = new HookError(message, "HOOK_INPUT_INVALID")): Promise<number> => {
          const failOpen = isToolEvent && failOpenForRoute(io.env, io.cwd);
          const reply = replyFailure(protocol, hookFailureText(error), isToolEvent, failOpen);
          if (isToolEvent) await handOver(reply); // item 17 L4
          persistFailure({ operation: eventKindOf(protocol, second) }, error, failureClass(error, false), failOpen); // f25 P3: after the reply is built
          return emit(reply);
        };
        try {
          const text = await readAll(io.stdin);
          let payload: unknown;
          try { payload = text.trim() === "" ? {} : JSON.parse(text); } catch { return await unreadable(`stdin is not JSON (${second})`); }
          if (payload === null || typeof payload !== "object" || Array.isArray(payload)) return await unreadable(`stdin must be a JSON object (${second})`);
          return emit(await runHook(protocol, second, payload as Record<string, unknown>, hookIo));
        } catch (error) {
          return await unreadable("", error);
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
