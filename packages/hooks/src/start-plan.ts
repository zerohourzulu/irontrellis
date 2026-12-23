/**
 * The hook command's start step plan. No command module is among this module's dependencies (Astra-Sec finding 2, AS-2).
 */
import { resolve } from "node:path";
import { accountPlatform, configurationProblem, flag, parse, str } from "./argv.ts";
import { defaultStateHome, initHistoryPath } from "./state-paths.ts";

/**
 * SPEC-HEAP-SELF-RAISE-05 4.3: the start step's plan (start.ts decides it before the command graph loads): init, and choose
 * 2 where it still runs init, on the history init would open, from the arguments and the environment alone. Every other command, and
 * anything that does not parse, has no plan. Nothing is read: the step's own stat decides whether the history exists.
 */
export function hookHeapRaisePlan(argv: readonly string[], env: NodeJS.ProcessEnv, cwd: string): Readonly<{ historyPath: string; command: string }> | undefined {
  const o = parse(argv);
  const [first, second] = o.positionals;
  if (flag(o, "help") || flag(o, "version") || !(first === "init" || (!accountPlatform && first === "choose" && second === "2")) || configurationProblem(o)) return undefined;
  const history = first === "init" ? str(o, "history") : undefined;
  return Object.freeze({ historyPath: initHistoryPath({ project: resolve(cwd, str(o, "dir") ?? "."), history, stateHome: defaultStateHome(env) }), command: "irontrellis-hook init" });
}
