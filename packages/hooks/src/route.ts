/**
 * The two install routes of the Claude Code guard (founder 4bu; the coordinator's design OK of 2026-10-23): the
 * `irontrellis` Claude Code plugin and the hook entries `irontrellis-hook install claude-code --write` writes. They run the
 * same guard; each detects the other, and only one decides.
 *
 * States of a project (the realpath of CLAUDE_PROJECT_DIR, else the working directory), in this order of precedence:
 *   hook      a verified hook route: for all four events, the project or user settings hold exactly the entry install
 *             writes, `<absolute node> <this package's launcher> claude-code <Event>`. The plugin steps aside.
 *   both      as hook, with the plugin enabled too: the plugin steps aside, the hook warns once at SessionStart.
 *   plugin    an irontrellis-hook.json is found (or IRONTRELLIS_HOOK_CONFIG names one): the plugin runs the guard.
 *   declined  not set up, and the user chose `irontrellis-hook choose --decline` for this project: the plugin is silent.
 *   undecided not set up and no choice: the plugin shows a notice at each session start (not after a compaction) and leaves tool calls to the host.
 * A stored choice never applies once a config or a verified hook route exists: only an unconfigured project is declined.
 * In undecided and declined the plugin still refuses the agent's own attempts to choose, set up or edit the choice; these
 * shell-pattern refusals are best effort (a command can build a path dynamically). In plugin, hook and both the guard
 * protects Claude Code's whole configuration and its own (protect.ts, rule 3).
 * The route a session is admitted under is recorded per host session: when its config later vanishes or changes, the
 * plugin refuses the session's tool calls rather than treating the project as undecided.
 */
import { accessSync, constants, existsSync, readFileSync, realpathSync, statSync } from "node:fs";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";
import { PROJECT_SIBLINGS } from "./guard-account.ts";
import { CONFIG_ENV, CONFIG_FILE, findConfigFile } from "./config.ts";
import { HookError } from "./hook-error.ts";
import { canonicalProject, CHOICE_FILE_NAME, choiceFile, ensurePrivateDir, physicalPath, readPrivateJson, readPrivateJsonStrict, realpathLoose, readRegularFile, removePrivateFile, routeSessionFile, runtimePinFile, writePrivateFile, realpathLooseChecked, physicalPathChecked } from "./paths.ts";
import { claudeSettingsFiles, commandSpellings, controlCommand, FILE_TOOLS, HOOK_PATH_UNSAFE, hookEntryProgram, hookInterpreterRefusal, hookPathRefusal, OWN_LAUNCHER, powershellQuote, setupRefusal, SHELL_TOOLS, shellWords, type HookCheck } from "./protect.ts";
import { InspectionIncomplete } from "./guard-inspection.ts";
import { shellCommands } from "./shell-words.ts";
import { protocolFor } from "./protocols/index.ts";
import { GUARD_EVENTS } from "../bin/guard-events.mjs";
import type { Reply } from "./protocols/types.ts";

export const ROUTE_CHOICE_VERSION = "irontrellis-route-choice/1";

/**
 * MR-465: the plugin's hooks run `/bin/sh "${CLAUDE_PLUGIN_ROOT}/scripts/launch.sh" <Event>` on every OS; on Windows that needs a
 * POSIX sh, which Git for Windows (Git Bash) provides (MR-473: even with one, the plugin route is not supported on Windows in this release,
 * and launch.sh refuses guard events there; this lookup stays for the places it reports). Where one is looked for: Git for Windows' standard
 * places (Program Files, Program Files (x86), ProgramW6432, the per-user %LOCALAPPDATA%\Programs; Git\bin and Git\usr\bin),
 * then sh.exe in each PATH folder. Off Windows: /bin/sh, not checked. The environment's names in any case (Path, ProgramFiles).
 */
export function pluginShell(env: Env): Readonly<{ found: string | undefined; looked: readonly string[] }> {
  if (process.platform !== "win32") return { found: "/bin/sh", looked: [] };
  const get = (name: string): string | undefined => { const key = Object.keys(env).find((k) => k.toUpperCase() === name.toUpperCase()); const v = key === undefined ? undefined : env[key]; return v === undefined || v === "" ? undefined : v; };
  const local = get("LOCALAPPDATA");
  const roots = [get("ProgramFiles"), get("ProgramFiles(x86)"), get("ProgramW6432"), local === undefined ? undefined : join(local, "Programs")].filter((r): r is string => r !== undefined);
  const looked = [...new Set([...roots.flatMap((r) => [join(r, "Git", "bin", "sh.exe"), join(r, "Git", "usr", "bin", "sh.exe")]),
    ...(get("PATH") ?? "").split(";").filter((d) => d !== "").map((d) => join(d, "sh.exe"))])];
  const found = looked.find((p) => { try { return statSync(p).isFile(); } catch { return false; } });
  return { found, looked };
}
/**
 * MR-473 (supersedes MR-465's "needs Git Bash"): the plugin route is not supported on Windows in this release, whatever sh is present
 * (launch.sh refuses guard events there). The warning when it is chosen, set up or enabled on Windows; undefined elsewhere.
 */
export function pluginShellWarning(_env: Env, project?: string): string | undefined {
  if (process.platform !== "win32") return undefined;
  const notice = "The IronTrellis plugin route is not supported on Windows. Preview the direct hook in the intended project and review it before writing";
  return project === undefined ? notice : notice + ".\nirontrellis-hook install claude-code --dry-run --dir " + powershellQuote(project);
}
export type RouteChoice = "declined" | "use-hook";
export type RouteState = "undecided" | "declined" | "plugin" | "hook" | "both";
type Env = Readonly<Record<string, string | undefined>>;

/** The events and timeouts `install claude-code --write` writes (protocols/claude-code.ts). */
export const CLAUDE_EVENTS: Readonly<Record<string, number>> = Object.freeze({ SessionStart: 30, PreToolUse: 30, Stop: 30, SessionEnd: 10 });
/** The events whose entry also carries `"onFailure": "block"` (a timeout refuses the call, KI 61): Claude Code's guard events (MR-465: the one list, bin/guard-events.mjs). */
export const BLOCK_ON_FAILURE: readonly string[] = GUARD_EVENTS["claude-code"];
/** This package's own launcher; a verified hook route must run it. */
export const OWN_BIN = OWN_LAUNCHER;

const isRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);
const realOrSelf = (p: string): string => { try { return realpathSync(p); } catch { return p; } };

// ---------------------------------------------------------------- the choice store

/** The choice file (paths.ts): `<state home>/route-choices.json`, the state home being ~/.irontrellis or IRONTRELLIS_HOME. */
export { CHOICE_FILE_NAME, choiceFile };
export type ChoiceDocument = Readonly<{ projects: Readonly<Record<string, Readonly<{ choice: RouteChoice; at: string }>>>; corrupt: boolean }>;

export function readChoices(env: Env): ChoiceDocument {
  const file = choiceFile(env);
  if (!existsSync(file)) return { projects: {}, corrupt: false };
  const doc = choicesOf(readPrivateJson(file, CHOICE_LIMIT));
  return doc === undefined ? { projects: {}, corrupt: true } : { projects: doc.projects, corrupt: false };
}
const CHOICE_LIMIT = 1_048_576;
/**
 * The projects of a route choice document, or undefined when it is not one; `dropped`: the entries that are not route choices
 * (a reader skips them; MR-480: a writer refuses, since writing back would lose them).
 */
function choicesOf(doc: unknown): { projects: Record<string, { choice: RouteChoice; at: string }>; dropped: number } | undefined {
  if (!isRecord(doc) || doc.version !== ROUTE_CHOICE_VERSION || !isRecord(doc.projects)) return undefined;
  const projects: Record<string, { choice: RouteChoice; at: string }> = {};
  let dropped = 0;
  for (const [key, value] of Object.entries(doc.projects)) {
    if (key === "__proto__") { dropped += 1; continue; } // never a project path; assignment would replace the map's prototype
    if (isRecord(value) && (value.choice === "declined" || value.choice === "use-hook") && typeof value.at === "string") projects[key] = { choice: value.choice, at: value.at };
    else dropped += 1;
  }
  return { projects, dropped };
}

/** Record (or with `choice` undefined, remove) this project's choice; the file is written whole, 0600, by rename. */
export function writeChoice(env: Env, project: string, choice: RouteChoice | undefined, now: number): string {
  const file = choiceFile(env);
  // MR-479 (Astra HIGH at 62a18e8c): the whole file is rewritten from what was read, so it is read STRICTLY (readPrivateJsonStrict):
  // missing (ENOENT) starts empty; a file that could not be loaded (its name cannot be examined: MR-477's refusal; a link, not a
  // regular file, too large, unreadable after its lstat, not JSON, or not a route choice file) refuses, named, with the next step,
  // before anything is written. The other projects' choices are never written over.
  const read = readPrivateJsonStrict(file, CHOICE_LIMIT);
  if (read.kind === "refused" && read.stage === "examine") throw new HookError(`the route choice file ${file} cannot be examined (${read.code}); nothing was written`);
  const notLoaded = (why: string): HookError => new HookError(`the route choice file ${file} could not be loaded (${why}); nothing was written: fix it or move it aside, then choose again`);
  if (read.kind === "refused") throw notLoaded(read.why);
  const loaded = read.kind === "loaded" ? choicesOf(read.value) : { projects: {}, dropped: 0 };
  if (loaded === undefined) throw notLoaded("it is not a route choice file");
  // MR-480: a PARTIAL parse is refused too: writing back would silently drop the entries that are not route choices.
  if (loaded.dropped > 0) throw notLoaded(`it holds ${loaded.dropped} ${loaded.dropped === 1 ? "entry that is" : "entries that are"} not a route choice`);
  const projects: Record<string, unknown> = { ...loaded.projects };
  if (choice === undefined) delete projects[project];
  else projects[project] = { choice, at: new Date(now).toISOString() };
  writePrivateFile(file, `${JSON.stringify({ version: ROUTE_CHOICE_VERSION, projects }, null, 2)}\n`);
  return file;
}

// ---------------------------------------------------------------- the settings files

/** The settings files Claude Code reads hooks and enabled plugins from (the user's in CLAUDE_CONFIG_DIR when set): protect.ts. */
export const settingsFiles = (project: string, env: Env): readonly string[] => claudeSettingsFiles(project, env);
const readSettings = (file: string): Record<string, unknown> | undefined => {
  try { const doc: unknown = JSON.parse(readRegularFile(file)); return isRecord(doc) ? doc : undefined; } catch { return undefined; }
};
/** MR-480: a Claude Code settings file read strictly: missing (ENOENT; ENOTDIR: a component is not a folder), loaded, or there but not loadable. */
export type SettingsRead = { kind: "missing" } | { kind: "loaded"; doc: Record<string, unknown> } | { kind: "unloadable"; why: string };
export function readSettingsStrict(file: string): SettingsRead {
  let text: string;
  try { text = readRegularFile(file); } catch (error) {
    const code = (error as { code?: unknown } | null)?.code;
    if (code === "ENOENT" || code === "ENOTDIR") return { kind: "missing" };
    return { kind: "unloadable", why: typeof code === "string" ? code : "it cannot be read" };
  }
  let doc: unknown;
  try { doc = JSON.parse(text); } catch { return { kind: "unloadable", why: "it is not valid JSON" }; }
  return isRecord(doc) ? { kind: "loaded", doc } : { kind: "unloadable", why: "it is not a JSON object" };
}

/** Whether the `irontrellis` plugin is enabled (user, then project, then local settings; a later file overrides). */
export function pluginEnabled(project: string, env: Env): boolean {
  let enabled = false;
  for (const file of settingsFiles(project, env)) {
    const plugins = readSettings(file)?.enabledPlugins;
    if (!isRecord(plugins)) continue;
    for (const [key, value] of Object.entries(plugins)) if (key.split("@")[0] === "irontrellis" && typeof value === "boolean") enabled = value;
  }
  return enabled;
}

/**
 * Whether Claude Code's settings switch every hook off (`"disableAllHooks": true`; user, then project, then local, a later
 * file overriding): then neither route runs the guard (independent review A, RA-04).
 */
export function hooksDisabled(project: string, env: Env): boolean {
  return hooksSwitch(project, env).state === "off";
}

/**
 * MR-480: whether Claude Code runs hooks here, in three states: on, off (`disableAllHooks`), or unknown when a settings file that
 * could set it is there but cannot be loaded and no later file sets it. Unknown is never reported as guarded (MR-462: no claim
 * IronTrellis cannot check).
 */
export type HooksSwitch = Readonly<{ state: "on" | "off" | "unknown"; file?: string; why?: string }>;
export function hooksSwitch(project: string, env: Env): HooksSwitch {
  let now: HooksSwitch = { state: "on" };
  for (const file of settingsFiles(project, env)) {
    const read = readSettingsStrict(file);
    if (read.kind === "unloadable") now = { state: "unknown", file, why: read.why };
    else if (read.kind === "loaded" && typeof read.doc.disableAllHooks === "boolean") now = { state: read.doc.disableAllHooks ? "off" : "on", file };
  }
  return now;
}

export type HookRoute = Readonly<{ verified: boolean; unrecognized: readonly string[]; files: readonly string[] }>;

/** An absolute, executable regular file (the interpreter a hook entry names). */
const executable = (p: string): boolean => { try { return statSync(p).isFile() && (accessSync(p, constants.X_OK), true); } catch { return false; } };
const sameKeys = (o: Record<string, unknown>, keys: readonly string[]): boolean => Object.keys(o).length === keys.length && keys.every((k) => Object.hasOwn(o, k));

/**
 * The hook route in the settings files. Verified: for every one of the four events, some catch-all group (keys `hooks`,
 * and `matcher` "", "*" or absent) holds a handler with exactly install's keys, `type: "command"`, install's timeout (and for
 * PreToolUse `"onFailure": "block"`) and
 * exactly the command install writes, `/bin/sh -c '<HOOK_WRAPPER>' <node> <launcher> claude-code <Event>`, where <node> is
 * an absolute executable, <launcher> resolves through symlinks to this package's own launcher, and neither holds a shell
 * metacharacter. Any other handler that mentions
 * irontrellis-hook (any case, quotes and escapes removed) is listed as unrecognized; it never makes the plugin step aside.
 * On win32 (MR-439 item 4) the entry install writes is the exec form, `"command": <node>, "args": [<launcher>, "claude-code",
 * <Event>]` (and the shell form is not the route there). MR-448: its node must be the Node.js running this check
 * (hookInterpreterRefusal: the same resolved path and file, no UNC path or link, every read made) and its launcher must pass
 * hookPathRefusal (inside the account's own profile, MR-440 item 2); an entry that fails is listed with the reason, and the
 * plugin keeps guarding. `check` is for tests (default: the real profile, file system and running Node).
 */
export function hookRoute(project: string, env: Env, ownBin: string = OWN_BIN, check: HookCheck = {}): HookRoute {
  const win32 = process.platform === "win32";
  const own = realOrSelf(ownBin), found = new Set<string>(), unrecognized: string[] = [], files: string[] = [];
  for (const file of settingsFiles(project, env)) {
    const hooks = readSettings(file)?.hooks;
    if (!isRecord(hooks)) continue;
    for (const [event, groups] of Object.entries(hooks)) {
      if (!Array.isArray(groups)) continue;
      for (const group of groups) {
        if (!isRecord(group) || !Array.isArray(group.hooks)) continue;
        const catchAll = (group.matcher === undefined || group.matcher === "" || group.matcher === "*") && (sameKeys(group, ["hooks"]) || sameKeys(group, ["matcher", "hooks"]));
        for (const handler of group.hooks) {
          if (!isRecord(handler)) continue;
          const command = typeof handler.command === "string" ? handler.command.trim() : "";
          const mentions = JSON.stringify(handler).replace(/['"\\`^]/g, "").toLowerCase().includes("irontrellis-hook");
          // Exactly install's entry, rebuilt from its node and launcher: no other quoting, metacharacter or word passes.
          const words = shellWords(command), node = words[3] ?? "", launcher = words[4] ?? "";
          const keys = BLOCK_ON_FAILURE.includes(event) ? ["type", "command", "timeout", "onFailure"] : ["type", "command", "timeout"];
          if (win32) {
            // The exec form: `command` is the node itself and `args` the launcher, the host and the event, nothing else.
            const args = Array.isArray(handler.args) && handler.args.every((a) => typeof a === "string") ? (handler.args as string[]) : undefined;
            const execNode = typeof handler.command === "string" ? handler.command : "", execLauncher = args?.[0] ?? "";
            // MR-448: the node must be the Node.js running this check (hookInterpreterRefusal, shared with install and doctor).
            const refusal = args === undefined ? undefined : hookInterpreterRefusal(execNode, check.fs, check.running) ?? hookPathRefusal(execLauncher, check.profile, check.fs);
            const ok = catchAll && sameKeys(handler, [...keys, "args"]) && handler.type === "command" && Object.hasOwn(CLAUDE_EVENTS, event) && handler.timeout === CLAUDE_EVENTS[event] &&
              (!BLOCK_ON_FAILURE.includes(event) || handler.onFailure === "block") &&
              args !== undefined && args.length === 3 && args[1] === "claude-code" && args[2] === event && refusal === undefined &&
              isAbsolute(execNode) && executable(execNode) && isAbsolute(execLauncher) && realOrSelf(execLauncher) === own;
            if (ok) { found.add(event); if (!files.includes(file)) files.push(file); }
            else if (mentions) unrecognized.push(`${file}: ${event}: ${args === undefined ? (command === "" ? JSON.stringify(handler) : command) : JSON.stringify([execNode, ...args])}${refusal === undefined ? "" : ` (${refusal.code}: ${refusal.text})`}`);
            continue;
          }
          const ok = catchAll && sameKeys(handler, keys) && handler.type === "command" && Object.hasOwn(CLAUDE_EVENTS, event) && handler.timeout === CLAUDE_EVENTS[event] &&
            (!BLOCK_ON_FAILURE.includes(event) || handler.onFailure === "block") &&
            words.length === 7 && !HOOK_PATH_UNSAFE.test(node) && !HOOK_PATH_UNSAFE.test(launcher) && command === `${hookEntryProgram(node, launcher)} claude-code ${event}` &&
            isAbsolute(node) && executable(node) && isAbsolute(launcher) && realOrSelf(launcher) === own;
          if (ok) { found.add(event); if (!files.includes(file)) files.push(file); }
          else if (mentions) unrecognized.push(`${file}: ${event}: ${command === "" ? JSON.stringify(handler) : command}`);
        }
      }
    }
  }
  return { verified: Object.keys(CLAUDE_EVENTS).every((e) => found.has(e)), unrecognized, files };
}

// ---------------------------------------------------------------- the state

export type RouteStatus = Readonly<{ project: string; state: RouteState; config: string | undefined; hook: HookRoute; pluginEnabled: boolean; hooksDisabled: boolean; hooksSwitch: HooksSwitch; choice: RouteChoice | undefined; choiceFile: string; choiceCorrupt: boolean }>;

export const projectOf = (env: Env, cwd: string): string => canonicalProject(env.CLAUDE_PROJECT_DIR !== undefined && env.CLAUDE_PROJECT_DIR !== "" ? env.CLAUDE_PROJECT_DIR : cwd);

export function routeStatus(env: Env, cwd: string, ownBin: string = OWN_BIN): RouteStatus {
  const project = projectOf(env, cwd);
  const fromEnv = env[CONFIG_ENV];
  const config = fromEnv !== undefined && fromEnv !== "" ? resolve(cwd, fromEnv) : findConfigFile(project);
  const hook = hookRoute(project, env, ownBin), enabled = pluginEnabled(project, env);
  const choices = readChoices(env), choice = choices.projects[project]?.choice;
  const state: RouteState = hook.verified ? (enabled ? "both" : "hook") : config !== undefined ? "plugin" : choice === "declined" ? "declined" : "undecided";
  const hooksOn = hooksSwitch(project, env);
  return { project, state, config, hook, pluginEnabled: enabled, hooksDisabled: hooksOn.state === "off", hooksSwitch: hooksOn, choice, choiceFile: choiceFile(env), choiceCorrupt: choices.corrupt };
}

/**
 * `irontrellis-hook statusline` (founder's live check 01): one line for Claude Code's `statusLine` setting, which the
 * user adds to their own settings (IronTrellis never writes it; in a guarded project the agent cannot change it). Guarded
 * requires a verified hook route or a configured, enabled plugin on a supported platform.
 * `admitted` (founder's live check 02): false when the statusLine input names a session the guard did not admit at
 * SessionStart, such as the session in which `choose 2` set the project up; undefined when no session is named.
 */
export function statusLine(status: RouteStatus, admitted?: boolean, platform: NodeJS.Platform = process.platform): string {
  // Claude Code runs no hook at all: whatever is set up, nothing guards this project (RA-04).
  const runs = status.state === "hook" || status.state === "both" || (status.state === "plugin" && status.pluginEnabled);
  if (status.hooksDisabled && runs) return "IronTrellis: set up, but not guarded (Claude Code's disableAllHooks is on)";
  // MR-480: a settings file that could switch every hook off cannot be loaded: never "guarded".
  const sw = status.hooksSwitch;
  if (sw?.state === "unknown" && runs) return `IronTrellis: set up, but cannot tell whether it is guarded: ${sw.file} could not be loaded (${sw.why})`;
  // A plugin preference cannot establish Windows coverage. Keep switch
  // warnings above, and report only what the direct route check found.
  if (platform === "win32" && status.state === "plugin")
    return "IronTrellis: direct hook unverified. The Claude Code plugin is unsupported on Windows.";
  if (platform === "win32" && status.state === "both")
    return "IronTrellis: direct hook configured. Disable the Claude Code plugin on Windows." +
      (admitted === false ? " This session is not admitted." : "");
  const later = admitted === false ? "guarded from the next session" : "guarded";
  const notThis = admitted === false ? "; this session is not admitted" : "";
  switch (status.state) {
    case "hook": return `IronTrellis: ${later} (hook route${notThis})`;
    case "both": return `IronTrellis: ${later} (hook route; the plugin steps aside${notThis})`;
    case "plugin": return status.pluginEnabled ? `IronTrellis: ${later} (plugin route${notThis})` : "IronTrellis: set up, but not guarded (enable the IronTrellis plugin, or install the hook)";
    case "declined": return "IronTrellis: declined for this project";
    case "undecided": return status.choice === "use-hook" ? "IronTrellis: not set up (hook route chosen)" : "IronTrellis: not set up";
  }
}

// ---------------------------------------------------------------- the plugin's events

/**
 * The notice (founder's live check 01): numbered choices the user types here with Claude Code's `!` prefix (the command
 * then runs as the user's own, outside the hooks) or in their own terminal; `choose 1|2|3` are the short forms of
 * `--decline`, `init --agent claude-code` (the plugin route) and `--use-hook`.
 */
/** Founder's live check 02: `/exit` gives Claude no turn to remind the user, so the notice says it itself. */
export const LEAVE_LINE = "If you leave without choosing, you'll see this again next time.";
export const NOTICE_LINES = (status: RouteStatus): readonly string[] => status.choice === "use-hook" ? [
  `IronTrellis is enabled for ${status.project}; you chose the hook route, which is not set up yet. Type these here with the \`!\` prefix, or run them in your own terminal:`,
  "  ! irontrellis-hook init --agent claude-code",
  "  ! irontrellis-hook install claude-code --write",
  "Then start a new session. `! irontrellis-hook choose --status` shows this project's setting.",
  LEAVE_LINE,
] : [
  `IronTrellis is enabled for ${status.project} but not set up here. Choose one: type it here with the \`!\` prefix, or run it in your own terminal:`,
  "  1. ! irontrellis-hook choose 1   proceed without IronTrellis in this project",
  "  2. ! irontrellis-hook choose 2   set IronTrellis up here (the plugin route; then start a new session)",
  "  3. ! irontrellis-hook choose 3   use the hook route instead (then init, and install claude-code --write)",
  "`! irontrellis-hook choose --status` shows this project's setting.",
  LEAVE_LINE,
];

/**
 * What the agent is told beside the notice (SessionStart additionalContext): the user's choices, that only the user may
 * make one, and (founder's live check 01) what to say if the session ends with no choice made.
 */
export const NOTICE_CONTEXT = (status: RouteStatus): string => [
  `The user has been told: ${NOTICE_LINES(status).join("\n")}`,
  "Only the user may make this choice: do not run `irontrellis-hook choose`, `init` or `pin-runtime` yourself (IronTrellis refuses them); suggest the `!` command instead.",
  "If this session ends and the user has made no choice, say so when you sign off: \"Your choice about IronTrellis for this project hasn't been made yet, so you'll see this setup prompt next time, unless you run `! irontrellis-hook choose 1` (or 2 or 3).\"",
].join("\n");

const reservedPolicies: readonly string[] = process.platform === "linux" || process.platform === "darwin"
  ? [CONFIG_FILE, ...Object.values(PROJECT_SIBLINGS)] : [CONFIG_FILE];

/**
 * In undecided and declined: the agent may not make the choice for the user or set IronTrellis up: not run `choose`,
 * `init` or `pin-runtime`, not write the choice file or the plugin's runtime pin, not create an irontrellis-hook.json
 * (best effort for shell commands; a file tool is refused by its path).
 */
export function choiceProtection(env: Env, toolName: string, toolInput: Readonly<Record<string, unknown>>, cwd?: string): string | undefined {
  // Each also through its longest existing prefix (realpathLoose): a state home reached through a symlink must match while
  // the file does not exist yet (RA-14, where realOrSelf falls back to the unresolved path).
  const file = choiceFile(env), pin = runtimePinFile(env);
  const SETUP = "setting IronTrellis up is the user's act, not the agent's";
  // MR-485 item 3: an unknown resolution refuses, never a lexical compare (realpathLoose and physicalPath give the path as written
  // when where it leads is unknown).
  const UNKNOWN = "a path in the tool input could not be resolved on this computer, so IronTrellis cannot check it against the route choice and its setup files (UNCHECKABLE_INPUT)";
  // MR-488 item 2 (Astra at 4a5722c1): the protected names' spellings come from the SAME checked results the decision uses (never a
  // fallback spelling), and a protected name whose resolution is refused refuses, in both branches.
  const checkedSpellings = (f: string): string[] | undefined => {
    const loose = realpathLooseChecked(f), phys = physicalPathChecked(f, "/");
    return loose === undefined || phys === undefined ? undefined : [...new Set([f, loose, phys])];
  };
  const files = checkedSpellings(file), pins = checkedSpellings(pin);
  const NAMES_UNKNOWN = "the IronTrellis route choice and setup files could not be resolved on this computer, so IronTrellis cannot check the call against them (UNCHECKABLE_INPUT)";
  if (FILE_TOOLS.includes(toolName)) {
    const target = ["file_path", "notebook_path", "path", "target_file"].map((k) => toolInput[k]).find((v): v is string => typeof v === "string");
    if (target === undefined) return undefined;
    // A relative path is the agent's: from the event's cwd (RA-07), not this process's; lexically and as the file system
    // takes it (each symlink followed before a later `..`, RA-01).
    const base = cwd !== undefined && isAbsolute(cwd) ? cwd : process.cwd();
    const loose = realpathLooseChecked(resolve(base, target)), phys = physicalPathChecked(target, base);
    if (loose === undefined || phys === undefined || files === undefined || pins === undefined) return UNKNOWN;
    const ats = [...new Set([resolve(base, target), loose, phys])];
    if (ats.some((at) => files.includes(at))) return "the IronTrellis route choice is the user's, not the agent's";
    if (ats.some((at) => pins.includes(at) || reservedPolicies.includes(basename(at).toLowerCase()))) return SETUP;
    return undefined;
  }
  if (!SHELL_TOOLS.includes(toolName)) return undefined;
  let command: string;
  try { command = shellCommands(toolInput).join("\n"); } catch (error) {
    if (!(error instanceof InspectionIncomplete)) throw error;
    return `${error.why}, so IronTrellis cannot check it against the route choice and its setup files (UNCHECKABLE_INPUT)`;
  }
  if (command === "") return undefined;
  const hit = controlCommand(command);
  if (hit !== undefined) return setupRefusal(hit) ?? `choosing or setting up IronTrellis is for the user, not the agent (${hit})`;
  if (files === undefined || pins === undefined) return NAMES_UNKNOWN;
  // A shell command is matched by text: the names and their resolved spellings. An operand the hook cannot resolve (built when the
  // command runs, or reached through a link it cannot follow) is not checked against them (the shell claim's qualification).
  const spellings = commandSpellings(command);
  if (spellings.some((s) => s.includes(CHOICE_FILE_NAME) || files.some((f) => s.includes(f)))) return "the IronTrellis route choice is the user's, not the agent's";
  if (spellings.some((s) => reservedPolicies.some(name => s.toLowerCase().includes(name)) || pins.some((f) => s.includes(f)))) return SETUP;
  return undefined;
}

// ---------------------------------------------------------------- the route a session was admitted under

export type RouteSession = Readonly<{ state: RouteState; project: string; config: string | undefined }>;
const GUARDED: readonly RouteState[] = ["plugin", "hook", "both"];

// MR-481: the lenient readRouteSession (undefined when the record could not be loaded) is removed: it had no callers left after
// MR-480, and nothing new may pick it up. Every reader uses readRouteSessionStrict and decides what a refused record means.
/**
 * MR-479 (Astra HIGH at 62a18e8c): a session's route record read STRICTLY, for a caller that writes it back: missing (ENOENT),
 * loaded, or refused (it cannot be examined, opened or read; a link, not a regular file or too large; not JSON; not a route
 * session record). A record that could not be loaded is never taken as absent: the "admitted under" check would be skipped and
 * the record replaced.
 */
export type RouteSessionRead = Readonly<{ kind: "missing" } | { kind: "loaded"; session: RouteSession } | { kind: "refused"; why: string }>;
export function readRouteSessionStrict(env: Env, hostSessionId: string): RouteSessionRead {
  const read = readPrivateJsonStrict(routeSessionFile(env, hostSessionId));
  if (read.kind === "missing") return read;
  if (read.kind === "refused") return { kind: "refused", why: read.why };
  const doc = read.value;
  if (!isRecord(doc) || doc.version !== ROUTE_SESSION_VERSION || typeof doc.state !== "string" || !GUARDED.includes(doc.state as RouteState) || typeof doc.project !== "string") return { kind: "refused", why: "it is not a route session record" };
  // MR-480: a config that is present must be a path; one that is not is refused, never read as "no config" (the sticky-config
  // check would be skipped).
  if (Object.hasOwn(doc, "config") && typeof doc.config !== "string") return { kind: "refused", why: "its config is not a path" };
  // MR-481: an invariant per route state: a plugin admission is made under a config (pluginEvent writes the route's config), so one
  // without it is refused, never read as "no config to compare" (the sticky-config check would be skipped).
  if (doc.state === "plugin" && typeof doc.config !== "string") return { kind: "refused", why: "it records a plugin admission without its config" };
  return { kind: "loaded", session: { state: doc.state as RouteState, project: doc.project, config: typeof doc.config === "string" ? doc.config : undefined } };
}
export function writeRouteSession(env: Env, hostSessionId: string, session: RouteSession, now: number): void {
  const file = routeSessionFile(env, hostSessionId);
  ensurePrivateDir(dirname(dirname(file))); ensurePrivateDir(dirname(file));
  writePrivateFile(file, `${JSON.stringify({ version: ROUTE_SESSION_VERSION, ...session, at: new Date(now).toISOString() })}\n`);
}
export const ROUTE_SESSION_VERSION = "irontrellis-route-session/1";

export type PluginIo = Readonly<{ env: Env; cwd: string; now?: () => number }>;

/**
 * One plugin hook event. `forward` runs the guard itself with the config the route found (the plugin route); the other
 * states answer here. The route's project is CLAUDE_PROJECT_DIR, else the project the session was admitted in, else the
 * hook's own working directory (never the event's cwd, which follows the agent's `cd`). A session admitted under plugin,
 * hook or both whose config has since vanished or changed is refused (PreToolUse) or warned about (the other events),
 * never treated as undecided. The plugin exits 2 only for PreToolUse; a failure on any other event is a warning (exit 1).
 */
export async function pluginEvent(eventName: string, payload: Readonly<Record<string, unknown>>, io: PluginIo, forward: (config: string, project: string) => Promise<Reply>): Promise<Reply> {
  const protocol = protocolFor("claude-code")!;
  const sessionId = typeof payload.session_id === "string" ? payload.session_id : "";
  // MR-479: read strictly; a record that could not be loaded is refused below, before anything is written.
  const sessionRead: RouteSessionRead = sessionId === "" ? { kind: "missing" } : readRouteSessionStrict(io.env, sessionId);
  const admitted = sessionRead.kind === "loaded" ? sessionRead.session : undefined;
  const hasProjectDir = io.env.CLAUDE_PROJECT_DIR !== undefined && io.env.CLAUDE_PROJECT_DIR !== "";
  const toolName = typeof payload.tool_name === "string" ? payload.tool_name : "";
  const toolInput = isRecord(payload.tool_input) ? payload.tool_input : {};
  const deny = (reason: string): Reply => protocol.replyTool({ kind: "tool", sessionId, cwd: undefined, toolName, toolInput, toolUseId: undefined, canAsk: true, mcpServer: undefined, deferTo: undefined }, { verdict: "deny", reason });
  let status: RouteStatus;
  try {
    status = routeStatus(hasProjectDir || admitted === undefined ? io.env : { ...io.env, CLAUDE_PROJECT_DIR: admitted.project }, io.cwd);
  } catch (error) {
    // MR-481: the route's config could not be examined (findConfigFile refuses): never read as unconfigured or as an ancestor's
    // config. A tool call is refused; another event is answered with the reason. Nothing is written.
    const why = error instanceof Error ? error.message : String(error);
    return eventName === "PreToolUse" ? deny(`IronTrellis · DENY: ${why}`) : protocol.replyError(`IronTrellis: ${why}`, false);
  }
  const guarded = GUARDED.includes(status.state);
  const end = (reply: Reply): Reply => { if (eventName === "SessionEnd" && sessionId !== "") removePrivateFile(routeSessionFile(io.env, sessionId)); return reply; };
  if (sessionRead.kind === "refused") {
    // MR-479: the record this session was admitted under could not be loaded: the session cannot be checked against it, and the
    // record is not replaced (nor removed). A tool call is refused; another event is answered with the reason.
    const why = `this session's route record ${routeSessionFile(io.env, sessionId)} could not be loaded (${sessionRead.why}); nothing was written: the session cannot be checked against the route it was admitted under (fix the record or move it aside, or start a new session)`;
    return eventName === "PreToolUse" ? deny(`IronTrellis · DENY: ${why}`) : protocol.replyError(`IronTrellis: ${why}`, false);
  }
  if (admitted !== undefined && (!guarded || (status.state === "plugin" && admitted.config !== undefined && status.config !== admitted.config))) {
    const why = `this session was admitted under the ${admitted.state} route (config ${admitted.config ?? "none"}), which is now ${guarded ? `using ${status.config ?? "no config"}` : "gone (the config is missing or unreadable)"}; restore it, or end the session, in your own terminal`;
    return end(eventName === "PreToolUse" ? deny(`IronTrellis · DENY: ${why}`) : protocol.replyError(`IronTrellis: ${why}`, false));
  }
  if (guarded && sessionId !== "" && (admitted === undefined || admitted.state !== status.state)) {
    try { writeRouteSession(io.env, sessionId, { state: status.state, project: status.project, config: status.config }, (io.now ?? Date.now)()); } catch (error) {
      const why = `IronTrellis · DENY: cannot record this session's route (${error instanceof Error ? error.message : String(error)})`;
      if (eventName === "PreToolUse") return deny(why);
    }
  }
  if (status.state === "plugin") return end(await forward(status.config!, status.project));
  if (status.state === "hook" || status.state === "both") return end(protocol.replyIgnored()); // the settings hook is the one guard
  const quiet = protocol.replyIgnored();
  if (eventName === "PreToolUse") {
    const why = choiceProtection(io.env, toolName, toolInput, typeof payload.cwd === "string" ? payload.cwd : undefined);
    if (why !== undefined) return deny(`IronTrellis · DENY: ${why}`);
    return quiet; // nothing is set up, so nothing is enforced: the host's own permissions apply
  }
  if (eventName === "SessionStart" && status.state === "undecided") {
    // At each session start: startup, resume and clear show it (RA-05: the docs say so); after a compaction it is not shown again.
    if (payload.source === "compact") return quiet;
    return protocol.replySessionStart(NOTICE_CONTEXT(status), NOTICE_LINES(status).join("\n"));
  }
  return quiet;
}
