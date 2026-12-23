// MR-465 (KI 60, partial): the guard events of each host, in one place. A guard event is one whose failure must refuse the
// call: the host's tool events (Protocol.toolEvents), Claude Code's entries with "onFailure": "block" (route.ts BLOCK_ON_FAILURE)
// and Cursor's entries with "failClosed": true all read this table. It has no imports, so the launcher
// (bin/irontrellis-hook.mjs) can still read it when dist/ or core cannot be loaded.
export const GUARD_EVENTS = Object.freeze({
  "claude-code": Object.freeze(["PreToolUse"]),
  codex: Object.freeze(["PreToolUse"]),
  cursor: Object.freeze(["beforeShellExecution", "beforeMCPExecution", "preToolUse"]),
});

/**
 * Item 17, step 1 (STEP-1-DESIGN-04.md 2.1): the installed timeout of every event, in seconds, keyed by host. The installer
 * (protocols/*.ts install), route.ts (CLAUDE_EVENTS) and the plugin's hooks.json hold copies that test S21 keeps equal. The
 * front's limit for an event is four fifths of its timeout (design L1).
 */
export const HOOK_TIMEOUTS = Object.freeze({
  "claude-code": Object.freeze({ SessionStart: 30, PreToolUse: 30, Stop: 30, SessionEnd: 10 }),
  codex: Object.freeze({ SessionStart: 30, PreToolUse: 120, Stop: 30, SessionEnd: 3 }),
  cursor: Object.freeze({ sessionStart: 30, beforeShellExecution: 30, beforeMCPExecution: 30, preToolUse: 30, stop: 30, sessionEnd: 10 }),
});

/**
 * Direct installations with a tool check deadline and session waits, by host, system and route.
 * Other installations use the host timeout. See the release notes for the listed versions.
 * Each one passed a live check: on that host and system, an allowed call went through and a refused one was blocked.
 * Add an installation only after it has passed the same check.
 */
export const FRONT_COMBINATIONS = Object.freeze([
  "claude-code/linux/entry",
  "claude-code/darwin/entry",
  "codex/linux/entry",
  "codex/darwin/entry",
]);

/**
 * STEP-1-DESIGN-05-r3 section 3.1: the session events that get the wait of L14 (a), with [the event's deadline (four fifths of
 * its installed timeout), the reserve, the wait's ceiling], in milliseconds counted from the process's origin. The 10,000-record
 * trial figures (Astra 20261214T091350Z; founder MR-530 option A): starts and stops 8,000 / 10,000; the Claude Code and Cursor
 * ends 5,000 / 3,000 (before: 4,000 / 4,000); the final Codex end keeps its whole deadline as reserve and waits for
 * nothing: one observation, no process asked (ceiling 0). Every wait of an event ends by the same live deadline less reserve.
 */
export const SESSION_WAITS = Object.freeze({
  "claude-code": Object.freeze({ SessionStart: Object.freeze([24_000, 8_000, 10_000]), Stop: Object.freeze([24_000, 8_000, 10_000]), SessionEnd: Object.freeze([8_000, 5_000, 3_000]) }),
  codex: Object.freeze({ SessionStart: Object.freeze([24_000, 8_000, 10_000]), Stop: Object.freeze([24_000, 8_000, 10_000]), SessionEnd: Object.freeze([2_400, 2_400, 0]) }),
  cursor: Object.freeze({ sessionStart: Object.freeze([24_000, 8_000, 10_000]), stop: Object.freeze([24_000, 8_000, 10_000]), sessionEnd: Object.freeze([8_000, 5_000, 3_000]) }),
});
/** The wait of a session event, by host and event: { deadlineMs, reserveMs, ceilingMs }, or undefined when it has none. */
export function sessionWaitFor(host, event) {
  const row = Object.hasOwn(SESSION_WAITS, host) && Object.hasOwn(SESSION_WAITS[host], event) ? SESSION_WAITS[host][event] : undefined;
  return row === undefined ? undefined : { deadlineMs: row[0], reserveMs: row[1], ceilingMs: row[2] };
}

// These are public format identifiers. The account reader still has
// to verify the process, the selected record and the bound policy.
export const ACCOUNT_ENTRY_TOKENS = Object.freeze({ project: "1.project", user: "1.user", plugin: "plugin.v1" });
export function accountEventWords(args) {
  const plugin = args[0] === "plugin";
  if (args.length !== (plugin ? 4 : 3)) return undefined;
  const host = args[plugin ? 1 : 0], event = args[plugin ? 2 : 1], argument = args.at(-1);
  if (typeof host !== "string" || typeof event !== "string" || (plugin && host !== "claude-code") ||
      !Object.hasOwn(HOOK_TIMEOUTS, host) || !Object.hasOwn(HOOK_TIMEOUTS[host], event)) return undefined;
  const token = plugin ? ACCOUNT_ENTRY_TOKENS.plugin :
    argument === "--entry=" + ACCOUNT_ENTRY_TOKENS.project ? ACCOUNT_ENTRY_TOKENS.project : ACCOUNT_ENTRY_TOKENS.user;
  if (argument !== "--entry=" + token) return undefined;
  return Object.freeze({ host, event, route: plugin ? "plugin" : "hook", argument, token, tool: isGuardEvent(args) });
}
/**
 * The POSIX account form carries one final entry argument. Timing
 * classification never strips it from the words sent to the worker.
 */
export function sessionWaitOf(args, platform = process.platform) {
  const form = platform === "darwin" || platform === "linux" ? accountEventWords(args) : undefined;
  if (form) args = args.slice(0, -1);
  const plugin = args[0] === "plugin";
  if (args.length !== (plugin ? 3 : 2) || args.some((a) => typeof a !== "string" || a.startsWith("-"))) return undefined;
  if (plugin && args[1] !== "claude-code") return undefined;
  const host = plugin ? args[1] : args[0], event = plugin ? args[2] : args[1];
  const wait = sessionWaitFor(host, event);
  if (wait === undefined || !FRONT_COMBINATIONS.includes(`${host}/${platform}/${plugin ? "plugin" : "entry"}`)) return undefined;
  return { host, event, ...wait };
}

/** L4: how long the front stays for the worker's writes after the delivery, in milliseconds; Core's default recordBudgetMs. */
export const RECORDING_ALLOWANCE_MS = 250;
/** L8: the slots of a route (proposed 12, set by measurement M6, never above 16). */
export const WORKERS_PER_ROUTE = 12;
/** L8, L10: the helper slots of a route. */
export const HELPERS_PER_ROUTE = 2;

/** The front's limit for an event, in milliseconds (four fifths of its installed timeout), or undefined for an unknown one. */
export function frontLimitMs(host, event) {
  const row = Object.hasOwn(HOOK_TIMEOUTS, host) ? HOOK_TIMEOUTS[host] : undefined;
  return row !== undefined && Object.hasOwn(row, event) ? row[event] * 800 : undefined;
}

/**
 * Whether the front of step 1 is on for this command line on this system: a guard or session event of a listed combination.
 */
export function frontIsOn(args, platform = process.platform) {
  if (!isGuardEvent(args)) return sessionWaitOf(args, platform) !== undefined;
  const route = args[0] === "plugin" ? "plugin" : "entry", host = args[0] === "plugin" ? args[1] : args[0];
  return FRONT_COMBINATIONS.includes(`${host}/${platform}/${route}`);
}

/**
 * Whether a command line (the arguments after the launcher) is a guard event: `<host> <event>` or `plugin claude-code <event>`.
 * Anything else (init, install, a non-guard event) is not.
 */
export function isGuardEvent(args) {
  const [first, second, third] = args;
  const [host, event] = first === "plugin" ? [second, third] : [first, second];
  return Object.hasOwn(GUARD_EVENTS, host) && GUARD_EVENTS[host].includes(event);
}
