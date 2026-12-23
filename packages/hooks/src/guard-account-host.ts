/** Shared settings format. The hook can compare a recorded entry
 * without importing the installer or rewriting any host settings. */
import { isAbsolute, join } from "node:path";
import { parseStrictJson } from "@ramex-labs/irontrellis";
import { HookError } from "./hook-error.ts";
import type { InstallEntry, Protocol } from "./protocols/types.ts";
import { accountHostProgram, claudeConfigDir, codexHomeDir } from "./protect.ts";
import { ACCOUNT_LIMIT, accountDigest, type AccountEntry } from "./guard-account.ts";

const isRecord = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === "object" && !Array.isArray(value);

/** Canonical JSON (sorted keys) for comparing handlers regardless of key order. */
export const canonical = (value: unknown): string => {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (isRecord(value)) return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`).join(",")}}`;
  return JSON.stringify(value);
};

/** The handlers in one event entry: a Claude Code / Codex matcher group (`{ hooks: [...] }`) or a Cursor handler itself. */
export const handlersOf = (entry: unknown): readonly unknown[] =>
  isRecord(entry) && Array.isArray(entry.hooks) ? entry.hooks : isRecord(entry) && typeof entry.command === "string" ? [entry] : [];
/** A matcher group that applies to every tool: no matcher, `""` or `"*"`. */
export const isCatchAll = (group: Record<string, unknown>): boolean => group.matcher === undefined || group.matcher === "" || group.matcher === "*";

export const accountGroup = (group: Record<string, unknown>): boolean =>
  isCatchAll(group) && Object.keys(group).every(k => k === "matcher" || k === "hooks");

export type AccountProposal = Omit<AccountEntry, "entriesDigest" | "settings">;

/** The account installer derives its destination from the explicit scope.
 * Never consult the current directory or the host process environment. */
export function accountSettingsPath(home: string, row: AccountProposal): string {
  const { host, project, scope, selectors: { capture } } = row;
  if (!isAbsolute(home) || (scope === "project" ? !project || !isAbsolute(project.path) : scope !== "user" || project !== null))
    throw new HookError("Choose an explicit project or user installation.");
  if (project) return join(project.path, host === "claude-code" ? ".claude/settings.json" : host === "codex" ? ".codex/hooks.json" : ".cursor/hooks.json");
  const env = { HOME: home, CLAUDE_CONFIG_DIR: capture.CLAUDE_CONFIG_DIR ?? undefined, CODEX_HOME: capture.CODEX_HOME ?? undefined };
  if (host === "claude-code") return join(claudeConfigDir(env), "settings.json");
  return join(host === "codex" ? codexHomeDir(env) : join(home, ".cursor"), "hooks.json");
}

/** Use each protocol's own event set, failure policy and timeout values.
 * Only replace the program portion of a fresh, disposable snippet. */
export function accountSnippet(protocol: Protocol, home: string, row: AccountProposal): InstallEntry {
  if (protocol.id !== row.host || row.route === "plugin") throw new HookError("The host entry does not match this installation.");
  const snippet = protocol.install("irontrellis-hook");
  const events = snippet.content.hooks as Record<string, readonly unknown[]>;
  for (const [event, groups] of Object.entries(events)) {
    const handler = handlersOf(groups[0])[0];
    if (!isRecord(handler)) throw new HookError("Could not prepare the host settings.");
    Object.assign(handler, accountHostProgram(row, event, home));
  }
  return snippet;
}

export function sameProgram(handler: unknown, program: ReturnType<typeof accountHostProgram>): boolean {
  return isRecord(handler) && handler.command === program.command &&
    (program.args ? Array.isArray(handler.args) && canonical(handler.args) === canonical(program.args) : !Object.hasOwn(handler, "args"));
}

/** Compare every required event and its full handler with the installed
 * form. A matching file describes disk state only. It cannot tell the
 * caller which settings a running host loaded. */
export function recordedSettingsMatch(protocol: Protocol, home: string, row: AccountEntry, text: string): boolean {
  try {
    if (row.route === "plugin" || row.settings !== accountSettingsPath(home, row) ||
        Buffer.byteLength(text) > ACCOUNT_LIMIT) return false;
    const actual = parseStrictJson(text);
    if (!isRecord(actual) || !isRecord(actual.hooks) ||
        (Object.hasOwn(actual, "disableAllHooks") && actual.disableAllHooks !== false)) return false;
    const expected = accountSnippet(protocol, home, row).content;
    if (accountDigest(canonical(expected)) !== row.entriesDigest || !isRecord(expected.hooks)) return false;
    for (const [key, value] of Object.entries(expected)) {
      if (key !== "hooks" && canonical(actual[key]) !== canonical(value)) return false;
    }
    for (const [event, required] of Object.entries(expected.hooks)) {
      const groups = actual.hooks[event];
      if (!Array.isArray(groups) || !Array.isArray(required) || required.length !== 1) return false;
      const wanted = handlersOf(required[0])[0];
      if (!isRecord(wanted)) return false;
      const program = accountHostProgram(row, event, home);
      let found = false;
      for (const group of groups) {
        for (const handler of handlersOf(group)) {
          if (!sameProgram(handler, program)) continue;
          if (found || canonical(handler) !== canonical(wanted)) return false;
          if (row.host === "cursor" ? group !== handler :
            !isRecord(group) || !Array.isArray(group.hooks) || !accountGroup(group)) return false;
          found = true;
        }
      }
      if (!found) return false;
    }
    return true;
  } catch { return false; }
}
