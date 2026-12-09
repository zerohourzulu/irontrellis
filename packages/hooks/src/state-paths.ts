/**
 * Where the hook keeps its state and where init puts the history, from the arguments and the environment alone: the part of
 * paths.ts and setup.ts the start step's plan needs. Node built-ins only, so no command module is among this module's
 * dependencies (Astra-Sec finding 2, AS-2); paths.ts and setup.ts re-export it.
 */
import { createHash } from "node:crypto";
import { realpathSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";

/** Base of the per-user state (`~/.irontrellis`); `IRONTRELLIS_HOME` overrides it for `init` only. */
export const STATE_HOME_ENV = "IRONTRELLIS_HOME";
export const defaultStateHome = (env: Readonly<Record<string, string | undefined>> = {}): string => {
  const fromEnv = env[STATE_HOME_ENV];
  return fromEnv !== undefined && fromEnv !== "" ? resolve(fromEnv) : join(homedir(), ".irontrellis");
};

export const sha256Hex = (text: string): string => createHash("sha256").update(text, "utf8").digest("hex");

/** The canonical spelling of a project path (symlinks resolved when the directory exists). */
export const canonicalProject = (project: string): string => {
  const abs = resolve(project);
  try { return realpathSync(abs); } catch { return abs; }
};

/** `<stateHome>/projects/<first 16 hex of sha256(project path)>`. */
export const defaultStateDir = (project: string, stateHome: string): string =>
  join(stateHome, "projects", sha256Hex(canonicalProject(project)).slice(0, 16));

export const DEFAULT_HISTORY_NAME = "history.jsonl";

/** SPEC-HEAP-SELF-RAISE-05 4.1: the history init uses, from its options alone. init and the start-up step's plan both call it, so
 * the plan sizes exactly the file init opens. */
export function initHistoryPath(options: Readonly<{ project: string; history?: string | undefined; stateHome: string }>): string {
  const project = canonicalProject(options.project);
  return options.history === undefined ? join(defaultStateDir(project, options.stateHome), DEFAULT_HISTORY_NAME) : resolve(project, options.history);
}
