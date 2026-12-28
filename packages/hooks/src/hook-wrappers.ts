/** The hook entries that the installer writes and recognises, and the rule for the paths in them. */
import { HookError } from "./hook-error.ts";
import { lstatSync, realpathSync, statSync } from "node:fs";
import { ACCOUNT_REFUSAL, GUARD_EXEC_PREFIX, entryArgument } from "./guard-entry.ts";
import { claudeEntryPath, type AccountEntry } from "./guard-account.ts";
import { GUARD_EVENTS, HOOK_TIMEOUTS } from "../bin/guard-events.mjs";
import { userInfo } from "node:os";
import { isAbsolute, resolve } from "node:path";
import { shellQuote } from "./shell-quote.ts";

/**
 * Earlier Claude Code entries ran `/bin/sh -c '<wrapper>' <node> <launcher> claude-code <Event>`.
 * Keep this form for recognizing older entries during upgrades. Missing Node or launcher files gave
 * exit 2 for PreToolUse and exit 1 for other events. For PreToolUse, the wrapper also translated
 * a nonzero child exit to exit 2. See `accountHostProgram` for current direct entries on macOS and Linux.
 */
const oldClaudeWrapper = `[ -f "$0" ] && [ -x "$0" ] && [ -f "$1" ] || { [ "$3" = PreToolUse ] && exit 2; exit 1; }; if [ "$3" = PreToolUse ]; then "$0" "$@"; s=$?; [ "$s" -eq 0 ] || [ "$s" -eq 2 ] || s=2; exit "$s"; fi; exec "$0" "$@"`;
// Recognize both earlier forwarding forms for upgrade only.
function previousWrapper(guardEvents: readonly string[], previous = false): string {
  const events = guardEvents.join("|");
  const check = '[ -f "$0" ] && [ -x "$0" ] && [ -f "$1" ]';
  const forward = 'forward() { trap "" TERM INT HUP; p=${child:-$!}; if [ -n "$p" ]; then kill -"$1" "$p" 2>/dev/null; for i in 1 2 3 4 5 6 7 8; do kill -0 "$p" 2>/dev/null || break; /bin/sleep 0.075 2>/dev/null || break; done; kill -KILL "$p" 2>/dev/null; wait "$p" 2>/dev/null; fi; exit 2; }';
  const traps = 'trap "forward TERM" TERM; trap "forward INT" INT; trap "forward HUP" HUP';
  const run = 'exec 3<&0; "$0" "$@" <&3 3<&- & child=$!; exec 3<&-; wait "$child" 2>/dev/null; s=$?; trap - TERM INT HUP';
  const start = `case "$3" in ${events}) child=; ${forward}; ${traps};`;
  const rest = `esac; ${check} || exit 1; exec "$0" "$@"`;
  if (previous) return `${start} ${check} || exit 2; ${run}; [ "$s" -eq 0 ] && exit 0; exit 2;; ${rest}`;
  const refuse = 'startup() { printf "%s\\n" "IronTrellis could not start the hook. The call is refused. [HOOK_NO_ANSWER] Have the operator run irontrellis doctor in their own terminal before retrying." >&2; exit 2; }';
  return `${start} ${refuse}; ${check} || startup; ${run}; case "$s" in 0) exit 0;; 126|127) startup;; *) exit 2;; esac;; ${rest}`;
}
// Tool checks keep the host's stdin and preserve a completed 0 or 2.
// Codex needs a reason on stderr for any other child result. Keep the
// same entry grammar in the standalone CLI for exact route recognition.
function installedWrapper(guardEvents: readonly string[], codex = false, clean = false): string {
  const check = '[ -f "$0" ] && [ -x "$0" ] && [ -f "$1" ]';
  const startup = 'startup() { printf "%s\\n" "IronTrellis could not confirm a hook answer. The call is refused. [HOOK_NO_ANSWER] Have the operator run irontrellis doctor in their own terminal before retrying." >&2; exit 2; }';
  const finish = `finish() { trap "" TERM INT HUP; case "$1" in 0|2) exit "$1";; *) ${codex ? "startup" : "exit 2"};; esac; }`;
  // Forward at most once. Keep the wait status even if the child finished
  // before the trap ran. The grace period leaves time to reap a stuck child.
  const forward = [
    'forward() { trap "" TERM INT HUP;',
    '[ -z "$result" ] || finish "$result";',
    'p=${child:-$!}; [ -n "$p" ] || startup;',
    'if kill -"$1" "$p" 2>/dev/null; then',
    'for i in 1 2 3 4 5 6 7 8; do',
    'kill -0 "$p" 2>/dev/null || break;',
    '/bin/sleep 0.075 </dev/null >/dev/null 2>&1 || break;',
    'done;',
    'if kill -0 "$p" 2>/dev/null; then kill -KILL "$p" 2>/dev/null; fi;',
    'fi;',
    'wait "$p" 2>/dev/null; finish "$?"; }',
  ].join(" ");
  const traps = 'trap "forward TERM" TERM; trap "forward INT" INT; trap "forward HUP" HUP';
  // The wrapper's own shell may add names. Start Node with precisely
  // the same fixed environment as the wrapper on the new entry form.
  const invoke = (clean ? GUARD_EXEC_PREFIX.join(" ") + " " : "") + '"$0" "$@"';
  const run = `exec 3<&0; ${invoke} <&3 3<&- & child=$!; exec 3<&-; wait "$child" 2>/dev/null; result=$?; finish "$result"`;
  return `case "$3" in ${guardEvents.join("|")}) child=; result=; ${startup}; ${finish}; ${forward}; ${traps}; ${check} || startup; ${run};; esac; ${check} || exit 1; exec ${invoke}`;
}
/** The first command starts a fixed shell in an empty environment. Its
 * program is part of the script, never a host-supplied argument. The
 * shell assigns the first host word (Node) to $0 and the rest to $@. */
export function claudeEntryScript(): string {
  const body = [
    'refuse() { printf "%s\\n" "' + ACCOUNT_REFUSAL + '" >&2; exit 2; }',
    '[ "$#" -eq 4 ] && [ "$2" = claude-code ] || refuse',
    'case "$0" in /*) ;; *) refuse ;; esac',
    'case "$1" in /*/bin/irontrellis-hook.mjs|/*/bin/irontrellis-hook-client.mjs) ;; *) refuse ;; esac',
    'case "$3" in ' + Object.keys(HOOK_TIMEOUTS["claude-code"]).join("|") + ') ;; *) refuse ;; esac',
    'case "$4" in ' + entryArgument("user") + "|" + entryArgument("project") + ') ;; *) refuse ;; esac',
    installedWrapper(GUARD_EVENTS["claude-code"], false, true),
  ].join("\n");
  return "#!/bin/sh\nexec " + GUARD_EXEC_PREFIX.join(" ") + ' /bin/sh -c ' + shellQuote(body) + ' "$@"\n';
}

/** Render one approved POSIX direct or client entry. Neither the old
 * installer nor the Windows entry writer calls this function. */
export function accountHostProgram(
  row: Pick<AccountEntry, "host" | "scope" | "route" | "runtime" | "launcher">,
  event: string, home: string,
): Readonly<{ command: string; args?: readonly string[] }> {
  const { host, scope, route, runtime, launcher } = row;
  if ((process.platform !== "darwin" && process.platform !== "linux") ||
    !Object.hasOwn(HOOK_TIMEOUTS, host) || !Object.hasOwn(HOOK_TIMEOUTS[host], event) ||
    (route !== "hook" && route !== "client") || (scope !== "user" && scope !== "project") ||
    ![runtime, launcher.path].every(p => isAbsolute(p) && !HOOK_PATH_UNSAFE.test(p) && !/[\x00-\x1f\x7f]/.test(p))) {
    throw new HookError("The account hook entry could not be prepared.");
  }
  const tail = [runtime, launcher.path, host, event, entryArgument(scope)];
  if (host === "claude-code") {
    if (!isAbsolute(home) || resolve(home) !== home || /[\x00-\x1f\x7f]/.test(home))
      throw new HookError("The account hook entry could not be prepared.");
    return Object.freeze({ command: claudeEntryPath(home), args: Object.freeze(tail) });
  }
  // In the single command string, sh assigns the runtime to $0. Require
  // the other four words before selecting either branch by event.
  const arity = '[ "$#" -eq 4 ] || { printf "%s\\n" "' + ACCOUNT_REFUSAL + '" >&2; exit 2; }; ';
  const wrapper = arity + installedWrapper(GUARD_EVENTS[host], host === "codex", true);
  const [command, ...prefix] = GUARD_EXEC_PREFIX;
  const args = Object.freeze([...prefix, "/bin/sh", "-c", wrapper, ...tail]);
  return Object.freeze({ command: "exec " + [command, ...args].map(shellQuote).join(" ") });
}
export const HOOK_WRAPPER = installedWrapper(["PreToolUse"]);
/** Install can update an earlier entry. Only current wrappers count as a hook route. */
export const EARLIER_HOOK_WRAPPERS: readonly string[] = Object.freeze([
  previousWrapper(["PreToolUse"]), previousWrapper(["beforeShellExecution", "beforeMCPExecution", "preToolUse"]),
  previousWrapper(["PreToolUse"], true), previousWrapper(["beforeShellExecution", "beforeMCPExecution", "preToolUse"], true),
  oldClaudeWrapper, oldHostWrapper(["PreToolUse"]),
  oldHostWrapper(["beforeShellExecution", "beforeMCPExecution", "preToolUse"]), `[ -x "$0" ] && [ -f "$1" ] || { [ "$3" = PreToolUse ] && exit 2; exit 1; }; exec "$0" "$@"`]);
/** Characters a node or launcher path in a hook entry may not contain (the shell would read them). */
export const HOOK_PATH_UNSAFE = /[$`"'\\\n\r;&|<>(){}*?[\]!#~]/;
/**
 * MR-439 item 4 (F-C): on win32 a drive path (`X:\…`, no other colon) has backslashes for separators, so it is judged by
 * HOOK_PATH_UNSAFE without the backslash; every other character is refused there as on POSIX.
 */
const WIN32_DRIVE_PATH = /^[A-Za-z]:\\[^:]*$/;
export const HOOK_PATH_UNSAFE_DRIVE = /[$`"'\n\r;&|<>(){}*?[\]!#~]/;
// >>> the hook-entry rule (MR-448): packages/cli/src/doctor.ts holds the same text between these markers; doctor.test compares them.
/** Why a node or launcher path may not be named in a hook entry (each reason its own code), with the plain text. */
export type HookPathRefusal = Readonly<{ code: "HOOK_PATH_UNSAFE" | "HOOK_PATH_UNC" | "HOOK_PATH_OUTSIDE_PROFILE" | "HOOK_PATH_LINKED" | "HOOK_PATH_UNREADABLE" | "HOOK_PATH_UNRESOLVED" | "HOOK_NODE_OTHER_FILE" | "HOOK_NODE_OTHER_PATH"; text: string }>;
/** A file's identity: its volume, its file index on that volume and its size (Windows: volume serial number and file id). */
export type HookFileIdentity = Readonly<{ dev: bigint; ino: bigint; size: bigint }>;
/** The file-system reads the win32 checks make (a seam for tests); undefined: the read failed, which is never taken as success (MR-448). */
export type HookPathFs = Readonly<{ isLink: (path: string) => boolean | undefined; realpath: (path: string) => string | undefined; identity: (path: string) => HookFileIdentity | undefined }>;
const NATIVE_HOOK_PATH_FS: HookPathFs = Object.freeze({
  // Node's lstat reports a Windows junction as a symbolic link too.
  isLink: (p: string) => { try { return lstatSync(p).isSymbolicLink(); } catch { return undefined; } },
  realpath: (p: string) => { try { return realpathSync.native(p); } catch { return undefined; } },
  identity: (p: string) => { try { const s = statSync(p, { bigint: true }); return s.isFile() ? { dev: s.dev, ino: s.ino, size: s.size } : undefined; } catch { return undefined; } },
});
/** The account's own profile folder: on Windows the one its sign-in token names (os.userInfo, never USERPROFILE or HOME); undefined when the OS gives none. */
export const accountProfile = (): string | undefined => { try { const home = userInfo().homedir; return home === "" ? undefined : home; } catch { return undefined; } };
/** A win32 path for comparing: one separator, none at the end, one case (Windows compares names without case). */
const win32Key = (p: string): string => p.replace(/\//g, "\\").replace(/\\+$/, "").toLowerCase();
/**
 * Why `path` may not be named as the node or launcher of a hook entry; undefined when it may. POSIX: a shell character
 * (HOOK_PATH_UNSAFE), nothing else. win32 (MR-439 item 4), in this order: a UNC path (`\\server\share`, `\\?\`, `\\.\`);
 * a shell character (a drive path's backslashes are separators); for the launcher only (MR-440 item 2), a path outside the
 * account's own profile (`profile`, default accountProfile(); `.` and `..` segments count as outside); a junction or
 * symbolic link at any component, or a real path that differs from the path as written. MR-448: every component's lstat
 * and the realpath must succeed; a failed read is HOOK_PATH_UNREADABLE or HOOK_PATH_UNRESOLVED, never a pass. `role`
 * "node": the interpreter, which may be outside the profile (its folder's ACL is not checked).
 */
export function hookPathRefusal(path: string, profile?: string, fs: HookPathFs = NATIVE_HOOK_PATH_FS, role: "launcher" | "node" = "launcher"): HookPathRefusal | undefined {
  const shown = JSON.stringify(path);
  const unsafe: HookPathRefusal = { code: "HOOK_PATH_UNSAFE", text: `${shown} has a character a shell would read ($, quotes, ;, |, …)` };
  if (process.platform !== "win32") return HOOK_PATH_UNSAFE.test(path) ? unsafe : undefined;
  if (/^[\\/]{2}/.test(path)) return { code: "HOOK_PATH_UNC", text: `${shown} is a network (UNC) path; on Windows a hook entry names a file on a local drive` };
  if (WIN32_DRIVE_PATH.test(path) ? HOOK_PATH_UNSAFE_DRIVE.test(path) : HOOK_PATH_UNSAFE.test(path)) return unsafe;
  const key = win32Key(path);
  // MR-440 item 2: only the launcher must be inside the profile; the node may be outside it (the MSI's C:\Program Files\nodejs).
  // That folder's ACL is not checked: trust in Program Files rests on admin ownership, which IronTrellis does not verify.
  const home = role === "launcher" ? profile ?? accountProfile() : undefined, homeKey = home === undefined ? "" : win32Key(home);
  if (role === "launcher" && (homeKey === "" || !key.startsWith(`${homeKey}\\`) || key.split("\\").some((s) => s === "." || s === ".."))) {
    return { code: "HOOK_PATH_OUTSIDE_PROFILE", text: `${shown} is outside your own profile folder (${home ?? "unknown"}); on Windows a hook entry names a launcher inside it` };
  }
  const linked = (at: string): HookPathRefusal => ({ code: "HOOK_PATH_LINKED", text: `${shown} goes through a junction or symbolic link (${at}); on Windows a hook entry names the folder itself` });
  for (let i = 1; i <= path.length; i += 1) {
    if (i < path.length && path[i] !== "\\" && path[i] !== "/") continue;
    const component = path.slice(0, i);
    if (/^[A-Za-z]:$/.test(component) || /[\\/]$/.test(component)) continue;
    const link = fs.isLink(component);
    if (link === undefined) return { code: "HOOK_PATH_UNREADABLE", text: `${shown} cannot be checked: ${component} could not be read, so it is not known to be free of junctions and links` };
    if (link) return linked(component);
  }
  const real = fs.realpath(path);
  if (real === undefined) return { code: "HOOK_PATH_UNRESOLVED", text: `${shown} cannot be checked: its real path could not be read` };
  if (win32Key(real) !== key) return linked(real);
  return undefined;
}
/**
 * MR-448: why `node` may not be the interpreter of a Claude Code hook entry on Windows; undefined when it is the trusted
 * one. Positive identity: `node` passes hookPathRefusal as a node (no UNC path, no junction or link, every read made),
 * ends in .exe, and is the same file as the Node.js executable running this check (`running`, process.execPath): the same
 * resolved path and the same volume, file index and size. That proves the entry starts the very program that is running
 * IronTrellis's JavaScript, so it is Node; install writes that program (stableNode resolves to it), and the guard, the
 * statusline, choose and doctor run under it. It reads two stats and a realpath: no hash of node.exe and no process is
 * started, so the plugin's PreToolUse check stays cheap. A node.exe the check cannot match (another program, another copy, a
 * Node other than the one running) is not the route: the plugin keeps guarding. POSIX: the shell characters only, as before.
 */
/** Test seams for the hook-entry checks: the profile, the file-system reads and the running Node (defaults: the real ones). */
export type HookCheck = Readonly<{ profile?: string; fs?: HookPathFs; running?: string }>;
export function hookInterpreterRefusal(node: string, fs: HookPathFs = NATIVE_HOOK_PATH_FS, running: string = process.execPath): HookPathRefusal | undefined {
  const path = hookPathRefusal(node, undefined, fs, "node");
  if (path !== undefined || process.platform !== "win32") return path;
  const shown = JSON.stringify(node), realRunning = fs.realpath(running), theirs = fs.identity(running), mine = fs.identity(node), real = fs.realpath(node);
  if (realRunning === undefined || theirs === undefined) return { code: "HOOK_PATH_UNRESOLVED", text: `${shown} cannot be checked: the Node.js running IronTrellis (${running}) could not be read` };
  if (mine === undefined || real === undefined) return { code: "HOOK_PATH_UNREADABLE", text: `${shown} cannot be checked: it could not be read as a file` };
  if (!/\.exe$/i.test(node)) return { code: "HOOK_NODE_OTHER_FILE", text: `${shown} is not a .exe, so it is not the Node.js running IronTrellis (${realRunning})` };
  if (mine.size !== theirs.size) return { code: "HOOK_NODE_OTHER_FILE", text: `${shown} is not the Node.js running IronTrellis (${realRunning}): it is another program` };
  if (win32Key(real) !== win32Key(realRunning) || mine.dev !== theirs.dev || mine.ino !== theirs.ino) {
    return { code: "HOOK_NODE_OTHER_PATH", text: `${shown} is not the node.exe running IronTrellis (${realRunning}): it is another file; run irontrellis-hook install claude-code --write with the Node.js you use` };
  }
  return undefined;
}
// <<< the hook-entry rule
/**
 * The wrappers for Codex and Cursor (KNOWN-ISSUES 60, roadmap A-019), testing the host's own guard events: the events a
 * failure must block with exit 2 (Codex: PreToolUse; Cursor: beforeShellExecution, beforeMCPExecution and preToolUse, whose
 * entries install also writes with failClosed). Codex 0.163.0 runs a hook command as `$SHELL -lc "<command>"`
 * (codex-rs/hooks/src/engine/command_runner.rs:384-410) and Cursor through a shell, so the single-quoted wrapper reaches
 * /bin/sh intact and nothing is looked up through PATH.
 */
export const hostHookWrapper = (guardEvents: readonly string[]): string => installedWrapper(guardEvents, guardEvents.length === 1 && guardEvents[0] === "PreToolUse");
function oldHostWrapper(guardEvents: readonly string[]): string {
  const events = guardEvents.join("|");
  // Every blocking exit carries a reason on stderr: Codex blocks on exit 2 only when stderr holds one (codex-rs
  // hooks/src/events/pre_tool_use.rs:259-275); a failed run there never blocks. A guard's own exit 2 gets a reason line
  // after whatever the guard printed (it may print nothing, or only whitespace: Astra's KI60-R1), and any other non-zero
  // exit becomes 2 with the failure line. The text holds no single quote (the entry single-quotes the wrapper).
  return `[ -f "$0" ] && [ -x "$0" ] && [ -f "$1" ] || { case "$3" in ${events}) echo "IronTrellis: the guard is missing ($0 or $1); refused" >&2; exit 2;; esac; exit 1; }; case "$3" in ${events}) "$0" "$@"; s=$?; if [ "$s" -eq 2 ]; then echo "IronTrellis: refused by the guard" >&2; elif [ "$s" -ne 0 ]; then echo "IronTrellis: the guard failed (exit $s); refused" >&2; s=2; fi; exit "$s";; esac; exec "$0" "$@"`;
}
export const CODEX_HOOK_WRAPPER = hostHookWrapper(["PreToolUse"]);
export const CURSOR_HOOK_WRAPPER = hostHookWrapper(["beforeShellExecution", "beforeMCPExecution", "preToolUse"]);
/** The wrapper install writes for each host. */
export const HOOK_WRAPPERS: Readonly<Record<string, string>> = Object.freeze({ "claude-code": HOOK_WRAPPER, codex: CODEX_HOOK_WRAPPER, cursor: CURSOR_HOOK_WRAPPER });
export const hookEntryProgram = (node: string, launcher: string, wrapper: string = HOOK_WRAPPER): string => `/bin/sh -c '${wrapper}' ${shellQuote(node)} ${shellQuote(launcher)}`;
