/** POSIX guard startup inputs, before Core and before operator selectors.
 * There is no inherited host setting in either of the two assignments. */
import { entryToken, PLUGIN_TOKEN, type AccountEntry } from "./guard-account.ts";
import { accountEventWords } from "../bin/guard-events.mjs";
import { ACCOUNT_START } from "#test-seams";

export const ACCOUNT_REFUSAL = "IronTrellis could not verify this project's hook configuration. The call is refused. Upgrading means reinstalling. Run irontrellis-hook install in your own terminal.";
export const ACCOUNT_REINSTALL = "IronTrellis needs a new hook installation for this account. Upgrading means reinstalling. Run irontrellis-hook install in your own terminal.";

export const ACCOUNT_DISK_CHANGED = "IronTrellis found this project or its Node.js on a disk with another device number than at installation, as after a restart or a disk change. The call is refused. If you expect that disk, run irontrellis-hook install again in your own terminal. A project and Node.js on the disk of your home folder avoid this.";

/** Only the exact unversioned session openings get migration guidance.
 * This selects refusal text only. It never grants admission. */
export function unverifiedEntryMessage(args: readonly string[], tool: boolean): string {
  if (!tool) {
    if (args.length === 2 && (
      ((args[0] === "claude-code" || args[0] === "codex") && args[1] === "SessionStart") ||
      (args[0] === "cursor" && args[1] === "sessionStart"))) return ACCOUNT_REINSTALL;
    if (args.length === 3 && args[0] === "plugin" && args[1] === "claude-code" &&
        args[2] === "SessionStart") return ACCOUNT_REINSTALL;
  }
  return ACCOUNT_REFUSAL;
}

export const GUARD_ENV_ALLOW_LIST = Object.freeze(["PATH", "LC_ALL"] as const);
const values = Object.freeze({ PATH: "/usr/bin:/bin", LC_ALL: "C" });
export const GUARD_EXEC_PREFIX = Object.freeze([
  "/usr/bin/env", "-i", ...GUARD_ENV_ALLOW_LIST.map(name => name + "=" + values[name]),
] as const);

export function entryArgument(scope: AccountEntry["scope"]): string {
  return "--entry=" + entryToken(scope);
}

/** macOS can add __CF_USER_TEXT_ENCODING after env -i. We cannot tell
 * an OS-added value from one supplied by the caller. The value is never
 * used beyond this check. */
export function validAccountStartEnvironment(platform: NodeJS.Platform, env: Readonly<NodeJS.ProcessEnv>, uid?: number): boolean {
  if (platform !== "darwin" && platform !== "linux") return false;
  const names = Object.keys(env);
  if (!GUARD_ENV_ALLOW_LIST.every(name => names.includes(name) && env[name] === values[name])) return false;
  if (names.length === GUARD_ENV_ALLOW_LIST.length) return true;
  if (platform !== "darwin" || names.length !== GUARD_ENV_ALLOW_LIST.length + 1 ||
      !names.includes("__CF_USER_TEXT_ENCODING")) return false;
  const encoding = env.__CF_USER_TEXT_ENCODING;
  if (typeof encoding !== "string" || uid === undefined) return false;
  const match = /^(0x[0-9A-Fa-f]{1,8})(?::(?:0x[0-9A-Fa-f]{1,8}|[0-9]{1,10})){2}$/.exec(encoding);
  return match !== null && match[1]?.toLowerCase() === "0x" + uid.toString(16);
}

/** Check the process that actually started, before permitting imports
 * that read configuration. A valid form still needs account verification. */
export function accountStartToken(argument: string | undefined): AccountEntry["token"] | undefined {
  if (!validAccountStartEnvironment(process.platform, ACCOUNT_START?.environment ?? process.env, process.getuid?.())) return;
  if (argument === entryArgument("project")) return entryToken("project");
  if (argument === entryArgument("user")) return entryToken("user");
  if (argument === "--entry=" + PLUGIN_TOKEN) return PLUGIN_TOKEN;
  return;
}

/** For a public entry or the words retained after a worker binding.
 * This check precedes protocol parsing and any account file access. */
export function accountLaunchForm(args: readonly string[]) {
  const form = accountEventWords(ACCOUNT_START?.words(args) ?? args);
  if (!form || accountStartToken(form.argument) !== form.token) return;
  return form;
}
