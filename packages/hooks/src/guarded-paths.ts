/** The configuration and the installed guard that rule 3 of protect.ts keeps: where they are on this computer. */
import { existsSync, lstatSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { delimiter, dirname, isAbsolute, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { readRegularFile, readRuntimePin, realpathLoose, runtimePinFile } from "./paths.ts";
import { type Env, type Guarded, InspectionIncomplete, type Target, onWindows, within } from "./guard-inspection.ts";
import { shellWords } from "./shell-words.ts";

export const userHome = (env: Env): string => (env.HOME !== undefined && env.HOME !== "" ? env.HOME : homedir());
/** Claude Code's per-user directory: CLAUDE_CONFIG_DIR when it is set (an absolute path), else ~/.claude. */
export const claudeConfigDir = (env: Env = process.env): string => {
  const dir = env.CLAUDE_CONFIG_DIR;
  return dir !== undefined && dir !== "" && isAbsolute(dir) ? resolve(dir) : resolve(userHome(env), ".claude");
};
const packageRootOf = (file: string): string | undefined => {
  for (let dir = dirname(file); ; dir = dirname(dir)) {
    if (existsSync(join(dir, "package.json"))) return dir;
    if (dirname(dir) === dir) return undefined;
  }
};
/** This package's root (src/ and dist/ are one level down) and the root of the core package it runs on. */
const HOOKS_ROOT = fileURLToPath(new URL("..", import.meta.url)).replace(/[\\/]$/, "");
/** This package's launcher (bin/irontrellis-hook.mjs). */
export const OWN_LAUNCHER = join(HOOKS_ROOT, "bin", "irontrellis-hook.mjs");
const CORE_ROOT = ((): string | undefined => { try { return packageRootOf(fileURLToPath(import.meta.resolve("@ramex-labs/irontrellis"))); } catch { return undefined; } })();

export type Preview = Readonly<{
  anyKey: boolean;
  pin: ReturnType<typeof readRuntimePin>;
  programs: readonly string[];
  possibleExemptions: Set<Target>;
}>;

// ---------------------------------------------------------------- Claude Code's own configuration (rule 3)

/** Claude Code's settings files that hold hooks and enabled plugins: the user's (in CLAUDE_CONFIG_DIR when set), the project's, the local one. */
export const claudeSettingsFiles = (project: string, env: Env = process.env): readonly string[] =>
  [join(claudeConfigDir(env), "settings.json"), resolve(project, ".claude", "settings.json"), resolve(project, ".claude", "settings.local.json")];
/** Codex's user directory: CODEX_HOME when set (absolute), else ~/.codex (as setup.ts codexConfigFiles reads it). */
export const codexHomeDir = (env: Env = process.env): string => {
  const dir = env.CODEX_HOME;
  return dir !== undefined && dir !== "" && isAbsolute(dir) ? resolve(dir) : resolve(userHome(env), ".codex");
};
/** Under Codex's user directory, the data Codex itself keeps (session rollouts, logs): left out of the .codex name rule. */
export const CODEX_DATA_DIRS: readonly string[] = Object.freeze(["sessions", "archived_sessions", "log", "logs"]);
/** Under the user's Claude Code directory, the data Claude Code itself has the agent write with its file tools: auto memory and transcripts, plans, todos. */
export const CLAUDE_DATA_DIRS: readonly string[] = Object.freeze(["projects", "plans", "todos"]);

/** MR-481: true when something is at `path` (links followed), false only on ENOENT or ENOTDIR, else the error's code. */
export const configNameAt = (path: string): boolean | string => {
  try { statSync(path); return true; } catch (error) {
    const code = (error as { code?: unknown } | null)?.code;
    if (code !== "ENOENT" && code !== "ENOTDIR") return typeof code === "string" ? code : "unknown";
  }
  // MR-483: stat follows links, so ENOENT can mean a link whose target is missing: that is a configuration name in the
  // folder all the same (extracting into it could replace or follow it). Not there only when lstat finds nothing either.
  try { lstatSync(path); return true; } catch (error) {
    const code = (error as { code?: unknown } | null)?.code;
    return code === "ENOENT" || code === "ENOTDIR" ? false : typeof code === "string" ? code : "unknown";
  }
};
/** `program` (a bare name) on PATH, as the PATH entry spells it; undefined when absent. */
export function onPath(program: string, env: Env): string | undefined {
  for (const dir of (env.PATH ?? "").split(delimiter)) {
    if (dir === "" || !isAbsolute(dir)) continue;
    const candidate = join(dir, program);
    try { if (statSync(candidate).isFile()) return candidate; } catch { /* next */ }
  }
  return undefined;
}

/** The absolute programs of IronTrellis's hook entries in a settings file (`<node> <launcher> claude-code <Event>`). */
const hookPrograms = (file: string): string[] => {
  // MR-480: only a missing settings file (ENOENT; ENOTDIR: a component is not a folder) names no programs. One that is there
  // but cannot be loaded may name the interpreter and launcher the guard runs with: they would go unprotected, so the check
  // is refused (UNCHECKABLE_INPUT), never passed with fewer protected paths.
  let text: string;
  try { text = readRegularFile(file); } catch (error) {
    const code = (error as { code?: unknown } | null)?.code;
    if (code === "ENOENT" || code === "ENOTDIR") return [];
    throw new InspectionIncomplete(`the settings file ${file} cannot be loaded (${typeof code === "string" ? code : "it cannot be read"})`);
  }
  return parseHookPrograms(file, text);
};
export const parseHookPrograms = (file: string, text: string): string[] => {
  let doc: unknown;
  try { doc = JSON.parse(text); } catch { throw new InspectionIncomplete(`the settings file ${file} cannot be loaded (it is not valid JSON)`); }
  const hooks = doc !== null && typeof doc === "object" ? (doc as Record<string, unknown>).hooks : undefined;
  if (hooks === null || typeof hooks !== "object") return [];
  const out: string[] = [];
  for (const groups of Object.values(hooks as Record<string, unknown>)) {
    if (!Array.isArray(groups)) continue;
    for (const group of groups) {
      const handlers = group !== null && typeof group === "object" ? (group as Record<string, unknown>).hooks : undefined;
      if (!Array.isArray(handlers)) continue;
      for (const h of handlers) {
        const command = h !== null && typeof h === "object" && typeof (h as Record<string, unknown>).command === "string" ? (h as { command: string }).command : "";
        const words = shellWords(command);
        if (words.length >= 4 && words[words.length - 2] === "claude-code") out.push(...words.slice(0, -2).filter((w) => isAbsolute(w)));
        // MR-439 item 4: on win32 install writes the exec form, `{ command: <node>, args: [<launcher>, "claude-code", <Event>] }`.
        const args = process.platform === "win32" && h !== null && typeof h === "object" ? (h as Record<string, unknown>).args : undefined;
        if (Array.isArray(args) && args.length >= 3 && args[args.length - 2] === "claude-code") out.push(...[command, ...args.slice(0, -2)].filter((w): w is string => typeof w === "string" && isAbsolute(w)));
      }
    }
  }
  return out;
};
/** MR-464: Windows' default PATHEXT, used when the environment has none. */
export const WINDOWS_PATHEXT_DEFAULT = ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC";
/** An environment variable; on Windows by any case (an environment copied into an object keeps Windows' own spelling, Path). */
const envValue = (env: Env, name: string): string | undefined => {
  if (env[name] !== undefined || !onWindows()) return env[name];
  const key = Object.keys(env).find((k) => k.toUpperCase() === name);
  return key === undefined ? undefined : env[key];
};
/**
 * MR-464, MR-471: on Windows, the files a bare program name can run from PATH. Each resolver stops at another place (cmd's PATHEXT
 * order and its current folder, PowerShell's command order, CreateProcess, npm's shims), so nothing stops early: in EVERY PATH
 * folder (PATH split on ";"), the name with every PATHEXT extension (the environment's, else Windows' default), with .ps1
 * (PowerShell) and as it is (Git Bash), existing or not; and in each project folder (cmd looks in its current folder first) the
 * PATHEXT names, the ones cmd runs from there.
 * uncertain: why the set cannot be named in full, when PATH holds a relative entry (resolved against a current folder this
 * reading does not know; an empty entry is skipped, as Windows does) or PATHEXT an element outside ".<letters and digits>"
 * (empty, no leading dot, a separator or a wildcard): then a write, move, copy or delete whose target is a file called node or
 * irontrellis-hook, with or without an extension, is refused UNCHECKABLE_INPUT (configProtection); running such a program is not.
 */
export function windowsPathCandidates(programs: readonly string[], env: Env, folders: readonly string[] = []): Readonly<{ candidates: [string, string[]][]; uncertain: string | undefined }> {
  const rawExts = (envValue(env, "PATHEXT") ?? WINDOWS_PATHEXT_DEFAULT).split(";").map((e) => e.trim());
  const odd = rawExts.find((e) => !/^\.[A-Za-z0-9]+$/.test(e));
  const exts = [...new Set(rawExts.filter((e) => /^\.[A-Za-z0-9]+$/.test(e)).map((e) => e.toLowerCase()))];
  const path = envValue(env, "PATH");
  const entries = path === undefined || path === "" ? [] : path.split(";"); // no PATH: no folder (an empty entry inside one is uncertain)
  // An empty entry (";;", a trailing ";") is skipped by Windows (CreateProcess, cmd): no folder. A relative one is not.
  const loose = entries.find((d) => d.trim() !== "" && !isAbsolute(d));
  const uncertain = odd !== undefined ? `PATHEXT holds ${JSON.stringify(odd)}, which is not an extension IronTrellis can name`
    : loose !== undefined ? `PATH holds the relative entry ${JSON.stringify(loose)}` : undefined;
  const dirs = [...new Set(entries.filter((d) => d.trim() !== "" && isAbsolute(d)))];
  const candidates: [string, string[]][] = [];
  for (const program of programs) {
    const names = [...new Set([program, ...exts.map((e) => program + e), program + ".ps1"])];
    for (const dir of dirs) candidates.push([dir, names]);
    // cmd's current folder: only what cmd itself runs from there, the PATHEXT names (PowerShell and Git Bash do not look there; the
    // bare name is a word every "node x.js" command holds, not a file cmd runs).
    for (const dir of folders) if (!dirs.includes(dir)) candidates.push([dir, exts.map((e) => program + e)]);
  }
  return { candidates, uncertain };
}

/**
 * Whether `path` is inside the IronTrellis checkout itself: one of the projects whose root package.json is the workspace,
 * and not under any node_modules folder in it (a project that installs the hooks package keeps it protected). Only
 * there is the guard's own code left out of rule 3.
 */
export function inIronTrellisCheckout(projects: readonly string[], path: string): boolean {
  return projects.some((project) => {
    let name: unknown;
    try { name = (JSON.parse(readRegularFile(join(project, "package.json"), 1_048_576)) as { name?: unknown }).name; } catch { return false; }
    const root = { path: realpathLoose(project), prefix: false, what: "" }, real = realpathLoose(path);
    return name === IRONTRELLIS_WORKSPACE && within(real, root) && !relative(root.path, real).split(/[\\/]/).includes("node_modules");
  });
}

/**
 * What rule 3 protects, for the projects the guard serves (the route's project and the config's): the project's .claude/
 * tree and .mcp.json; the user's Claude Code directory (CLAUDE_CONFIG_DIR, and ~/.claude), its CLAUDE_DATA_DIRS
 * excepted; ~/.claude.json (and its copy in CLAUDE_CONFIG_DIR); the hosts' other configuration (GUARD-CODEX-CURSOR-01):
 * the project's .codex/ and .cursor/ trees, Codex's config.toml and hooks.json in CODEX_HOME (else ~/.codex), and
 * ~/.cursor/hooks.json, where an agent could switch its own hooks off; the plugin's root and the plugin cache; the installed hooks
 * and core packages; and the interpreter and launcher paths the guard runs with (process.execPath, PATH's node (MR-464: on Windows
 * every file a bare node or irontrellis-hook can resolve to on PATH, windowsPathCandidates), the
 * plugin's runtime pin, the programs of the hook entries), each as written. Code, interpreter and launcher paths inside a
 * project are left out: that is IronTrellis developed in its own checkout (README).
 */
export function guardedPaths(projects: readonly string[], env: Env, extra: readonly Target[] = [], preview?: Preview | "names"): Guarded {
  const t = (path: string, what: string): Target => ({ path: resolve(path), prefix: false, what });
  const userDirs = [...new Set([claudeConfigDir(env), resolve(userHome(env), ".claude")])];
  const plugin = env.CLAUDE_PLUGIN_ROOT, cache = env.CLAUDE_CODE_PLUGIN_CACHE_DIR;
  const config: Target[] = [
    ...projects.flatMap((p) => [t(join(p, ".claude"), "the project's Claude Code configuration (.claude/)"), t(join(p, ".mcp.json"), "the project's MCP servers (.mcp.json)")]),
    ...userDirs.map((d) => t(d, "the user's Claude Code configuration (~/.claude or CLAUDE_CONFIG_DIR)")),
    ...[...new Set([resolve(userHome(env), ".claude.json"), join(claudeConfigDir(env), ".claude.json")])].map((f) => t(f, "Claude Code's state file (.claude.json: folder trust and MCP servers)")),
    ...(cache !== undefined && cache !== "" && isAbsolute(cache) ? [t(cache, "the Claude Code plugin cache (CLAUDE_CODE_PLUGIN_CACHE_DIR)")] : []),
    ...projects.flatMap((p) => [t(join(p, ".codex"), "the project's Codex configuration (.codex/: config.toml and hooks.json)"), t(join(p, ".cursor"), "the project's Cursor configuration (.cursor/: hooks.json)")]),
    ...["config.toml", "hooks.json"].map((name) => t(join(codexHomeDir(env), name), `Codex's user configuration (${name} in CODEX_HOME or ~/.codex)`)),
    t(join(userHome(env), ".cursor", "hooks.json"), "Cursor's user hooks (~/.cursor/hooks.json)"),
  ];
  if (preview === "names") {
    const exempt = [
      ...userDirs.flatMap(d => CLAUDE_DATA_DIRS.map(name => t(join(d, name), ""))),
      ...CODEX_DATA_DIRS.map(name => t(join(codexHomeDir(env), name), "")),
    ];
    return { protect: [...config, ...extra], exempt, planted: [], uncertain: undefined, namesOnly: true };
  }
  // MR-539 addendum 05: both paths check the same pin and settings.
  const pin = preview ? preview.pin : readRuntimePin(env);
  // MR-480: a runtime pin that is there but cannot be loaded (cannot be read, or not two absolute paths) names the guard's
  // interpreter and launcher only for the plugin: the check is refused (UNCHECKABLE_INPUT), never passed without them.
  if (pin === undefined) {
    const pinFile = runtimePinFile(env);
    let there: boolean;
    try { lstatSync(pinFile); there = true; } catch (error) { const code = (error as { code?: unknown } | null)?.code; there = code !== "ENOENT" && code !== "ENOTDIR"; }
    if (there) throw new InspectionIncomplete(`the plugin's runtime pin ${pinFile} cannot be loaded (it cannot be read, or it does not name two absolute paths)`);
  }
  // MR-458 (b), MR-464: on Windows a bare name resolves through PATHEXT (node.cmd in an earlier folder wins over node.exe), so
  // PATH's node is guarded as every file that name can run (windowsPathCandidates), below; POSIX: the one node on PATH.
  const runtime = [process.execPath, OWN_LAUNCHER, ...(onWindows() ? [] : [onPath("node", env)]), pin?.node, pin?.launcher, ...(preview ? preview.programs : projects.flatMap((p) => claudeSettingsFiles(p, env).flatMap(hookPrograms)))]
    .filter((p): p is string => p !== undefined && isAbsolute(p));
  const code: Target[] = [
    ...(plugin !== undefined && plugin !== "" && isAbsolute(plugin) ? [t(plugin, "the IronTrellis plugin for Claude Code")] : []),
    t(HOOKS_ROOT, "the installed IronTrellis guard (the hooks package)"),
    ...(CORE_ROOT !== undefined ? [t(CORE_ROOT, "the installed IronTrellis core package")] : []),
    ...runtime.map((p) => t(p, "the interpreter or launcher the IronTrellis guard runs with")),
  ];
  const inCheckout = (p: string): boolean => !preview && inIronTrellisCheckout(projects, p);
  const possibleRoots = preview ? projects.filter(p => configNameAt(join(p, "package.json")) !== false)
    .map(p => t(realpathLoose(p), "")) : [];
  const protect: Target[] = [];
  for (const target of [...config, ...extra, ...code.filter((c) => !inCheckout(c.path))]) {
    // Each path as written and as its target now (a `brew upgrade` that moves the target is covered at the next check).
    const real = realpathLoose(target.path);
    const optional = preview && code.includes(target) && possibleRoots.some(root =>
      within(real, root) && !relative(root.path, real).split(/[\\/]/).includes("node_modules"));
    for (const path of new Set([target.path, real])) if (!protect.some((p) => p.path === path)) {
      const entry = { ...target, path };
      protect.push(entry);
      if (optional) preview.possibleExemptions.add(entry);
    }
  }
  // MR-464: on Windows, every file PATH's node and irontrellis-hook (Codex and Cursor entries name it bare) can resolve to,
  // existing or not (a planted node.cmd in an earlier folder is refused): matched by exact path, each folder also as resolved.
  const planted: Target[] = [];
  let uncertain: string | undefined;
  if (onWindows()) {
    const seen = new Set<string>();
    const resolved = new Map<string, string>(); // each PATH folder resolved once (both programs walk the same folders)
    const found = windowsPathCandidates(["node", "irontrellis-hook"], env, projects);
    uncertain = found.uncertain;
    for (const [dir, names] of found.candidates) {
      if (inCheckout(dir)) continue;
      if (!resolved.has(dir)) resolved.set(dir, realpathLoose(dir));
      for (const folder of new Set([dir, resolved.get(dir) as string])) for (const name of names) {
        const path = join(folder, name);
        if (!seen.has(path)) { seen.add(path); planted.push(t(path, "the interpreter or launcher the IronTrellis guard runs with")); }
      }
    }
  }
  const exempt = [
    ...userDirs.flatMap((d) => CLAUDE_DATA_DIRS.flatMap((name) => [...new Set([join(d, name), join(realpathLoose(d), name)])].map((path) => t(path, "")))),
    ...CODEX_DATA_DIRS.flatMap((name) => [...new Set([join(codexHomeDir(env), name), join(realpathLoose(codexHomeDir(env)), name)])].map((path) => t(path, ""))),
  ];
  return { protect, exempt, planted, uncertain };
}

/** The name of the IronTrellis workspace's root package.json (the in-checkout development exemption). */
const IRONTRELLIS_WORKSPACE = "irontrellis-workspace";
