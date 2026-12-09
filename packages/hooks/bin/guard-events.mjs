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
 * Whether a command line (the arguments after the launcher) is a guard event: `<host> <event>` or `plugin claude-code <event>`.
 * Anything else (init, install, a non-guard event) is not.
 */
export function isGuardEvent(args) {
  const [first, second, third] = args;
  const [host, event] = first === "plugin" ? [second, third] : [first, second];
  return Object.hasOwn(GUARD_EVENTS, host) && GUARD_EVENTS[host].includes(event);
}
