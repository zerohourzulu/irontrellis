/** MR-465: the guard events of each host (bin/guard-events.mjs; the one list). */
export declare const GUARD_EVENTS: Readonly<{ "claude-code": readonly string[]; codex: readonly string[]; cursor: readonly string[] }>;
/** Item 17, step 1: the installed timeouts in seconds, keyed by host then event. */
export declare const HOOK_TIMEOUTS: Readonly<Record<"claude-code" | "codex" | "cursor", Readonly<Record<string, number>>>>;
/** Item 17, step 1: the combinations for which the front is on. */
export declare const FRONT_COMBINATIONS: readonly string[];
export declare const RECORDING_ALLOWANCE_MS: number;
export declare const WORKERS_PER_ROUTE: number;
export declare const HELPERS_PER_ROUTE: number;
export declare function frontLimitMs(host: string, event: string): number | undefined;
export declare function frontIsOn(args: readonly string[], platform?: string): boolean;
/** Whether the arguments after the launcher are a guard event (`<host> <event>` or `plugin claude-code <event>`). */
export declare function isGuardEvent(args: readonly string[]): boolean;
/** STEP-1-DESIGN-05-r3 section 3.1: the session events' waits, [deadline, reserve, ceiling] in milliseconds. */
export declare const SESSION_WAITS: Readonly<Record<string, Readonly<Record<string, readonly [number, number, number]>>>>;
export type SessionWait = Readonly<{ deadlineMs: number; reserveMs: number; ceilingMs: number }>;
export declare function sessionWaitFor(host: string, event: string): SessionWait | undefined;
export declare const ACCOUNT_ENTRY_TOKENS: Readonly<{ project: "1.project"; user: "1.user"; plugin: "plugin.v1" }>;
export declare function accountEventWords(args: readonly string[]): Readonly<{
  host: keyof typeof HOOK_TIMEOUTS; event: string; route: "hook" | "plugin"; argument: string;
  token: typeof ACCOUNT_ENTRY_TOKENS[keyof typeof ACCOUNT_ENTRY_TOKENS]; tool: boolean;
}> | undefined;
export declare function sessionWaitOf(args: readonly string[], platform?: string): (SessionWait & Readonly<{ host: string; event: string }>) | undefined;
