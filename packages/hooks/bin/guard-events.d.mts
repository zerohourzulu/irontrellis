/** MR-465: the guard events of each host (bin/guard-events.mjs; the one list). */
export declare const GUARD_EVENTS: Readonly<{ "claude-code": readonly string[]; codex: readonly string[]; cursor: readonly string[] }>;
/** Whether the arguments after the launcher are a guard event (`<host> <event>` or `plugin claude-code <event>`). */
export declare function isGuardEvent(args: readonly string[]): boolean;
