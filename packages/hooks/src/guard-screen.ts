/**
 * Pre-decision H9 classification only. S15 forbids a digest, history or owner
 * open even for the label. The ordinary hook remains the sole decision maker.
 */
import { HookError } from "./hook-error.ts";
import { lstatSync } from "node:fs";
import { isAbsolute } from "node:path";
import { HookConfigError, loadConfig } from "./config.ts";
import { ColdGuard, withinScreenTime, type ScreenTool } from "./guard-handback.ts";
import { ENGINE_ENV } from "./guard-limits.ts";
import { canonicalProject } from "./paths.ts";
import { protectionFromNames, visibleProtection } from "./protect.ts";
import { readRouteSessionStrict } from "./route.ts";

type Env = Readonly<Record<string, string | undefined>>;
type Sources = Readonly<{
  config: typeof loadConfig;
  route: typeof readRouteSessionStrict;
  canonical: typeof canonicalProject;
  witnessName: (history: string) => boolean | undefined;
}>;

const local: Sources = {
  config: loadConfig, route: readRouteSessionStrict, canonical: canonicalProject,
  witnessName(history) {
    // Presence alone is enough. Never follow the last link or read the policy.
    try { lstatSync(history + ".witness.json"); return true; }
    catch (error) { return (error as NodeJS.ErrnoException).code === "ENOENT" ? false : undefined; }
  },
};

const policy = "IRONTRELLIS_WITNESS_POLICY";

/** The optional observations let an in-memory fixture exercise the same ordering. */
export function guardScreen(daemonEnv: Env, sources: Sources = local): ScreenTool {
  return (event, env, cwd, end) => {
    // An expired observation must not start another inspection or
    // contribute to a subset. ColdGuard turns this into a silent close.
    const checkpoint = (): void => {
      if (!withinScreenTime(end)) throw new HookError("screen deadline");
    };
    checkpoint();
    // A subset describes the sole established reason. Never load config,
    // admission or custody just to refine a count at an earlier stop.
    const stop = (subset: "ROUTE_STOP" | "PRECAUTION", loaded?: ReturnType<typeof loadConfig>) =>
      protectionFromNames(loaded, event.toolName, event.toolInput, event.cwd, env, cwd) ? "PROTECTIVE" : subset;
    if (ENGINE_ENV.some(k => k !== policy && (daemonEnv[k] ?? "") !== (env[k] ?? ""))) return stop("ROUTE_STOP");
    const project = env.CLAUDE_PROJECT_DIR;
    const dir = project && isAbsolute(project) ? project : undefined;
    let config;
    try {
      config = dir === undefined ? sources.config(env, cwd, event.cwd) : sources.config(env, dir);
    } catch (error) {
      if (error instanceof HookConfigError) return stop("PRECAUTION");
      throw error;
    }
    checkpoint();
    const route = sources.route(env, event.sessionId);
    checkpoint();
    if (route.kind === "refused") return stop("PRECAUTION", config);
    const admitted = route.kind === "loaded" ? route.session : undefined;
    if (admitted?.config !== undefined && admitted.project === sources.canonical(dir ?? cwd) &&
        sources.canonical(admitted.config) !== sources.canonical(config.path)) return stop("PRECAUTION", config);
    const protectionEnv = { ...env, CLAUDE_PROJECT_DIR: project || admitted?.project || cwd };
    checkpoint();
    const protection = visibleProtection(config, event.toolName, event.toolInput, event.cwd, protectionEnv);
    if (protection === "visible") return "PROTECTIVE";
    if (protection === "precaution") return stop("PRECAUTION", config);
    return { visiblePolicy: () => (env[policy] || daemonEnv[policy]) ? true : sources.witnessName(config.history) };
  };
}

export function coldGuardFor(version: string, daemonEnv: Env): ColdGuard {
  return new ColdGuard(version, guardScreen(daemonEnv));
}
