/** Shared by both ends before loading the command graph. The request
 * test checks the config and state names against their defining modules. */

export const GUARD_WAIT_MS = 2_000;
export const MAX_REQUEST_BYTES = 4 * 1024 * 1024;
/** What the hook reads from its environment (config.ts, paths.ts, route.ts, protect.ts, custody-paths.ts, guarded-paths.ts): the only variables a request may carry. */
export const CLIENT_ENV: readonly string[] = Object.freeze([
  "CLAUDE_PROJECT_DIR", "CLAUDE_CONFIG_DIR", "CLAUDE_PLUGIN_ROOT", "CLAUDE_CODE_PLUGIN_CACHE_DIR", "CODEX_HOME", "HOME", "PATH", "SSH_AUTH_SOCK",
  "IRONTRELLIS_HOOK_CONFIG", "IRONTRELLIS_HOME", "IRONTRELLIS_WITNESS_POLICY", "IRONTRELLIS_CHALLENGE_PROFILE",
]);
/** What the engine reads from the process environment: the daemon's own; a client with other values runs the hook. */
export const ENGINE_ENV: readonly string[] = Object.freeze(["IRONTRELLIS_WITNESS_POLICY", "IRONTRELLIS_CHALLENGE_PROFILE", "SSH_AUTH_SOCK"]);
