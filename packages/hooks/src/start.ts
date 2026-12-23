/**
 * SPEC-HEAP-SELF-RAISE-05 R1 and Astra-Sec finding 2 (AS-2): the start step of the irontrellis-hook command.
 * bin/irontrellis-hook.mjs imports this module and nothing else statically, calls startStep() first, and loads the command graph
 * (and core) only afterwards, by dynamic import. This module's dependencies are the step's (core's heap-start, start-reexec,
 * seam-read and the test seams) and the plan's (start-plan.ts, argv.ts, state-paths.ts): no command module and no other core
 * module. So the step removes the restart marker before any command module evaluates, and no command module evaluates in an
 * image the step replaces. test/heap-b-hook.test.mjs (AS-2) records the marker as each module evaluates.
 */
import { LITE_MODE_REFUSAL, LITE_MODE_REFUSAL_CODE, liteModeUnsupported, raiseHeapAtStart } from "@ramex-labs/irontrellis/internal-memory/heap-start";
import { hookHeapRaisePlan } from "./start-plan.ts";

/** init (and choose 2) on an existing history too large for this heap restarts this process in place once, with a larger
 * --max-old-space-size, when the machine has the memory; every other command has no plan, and this returns. */
export function startStep(argv: readonly string[] = process.argv, beforeRefusal?: (text: string) => boolean | void): void {
  // MR-513: refused before the history is read or anything is written; exit 2, so a host that asks before a tool call blocks it.
  if (liteModeUnsupported()) {
    const text = `IronTrellis: ${LITE_MODE_REFUSAL_CODE} — ${LITE_MODE_REFUSAL}\n`;
    if (!beforeRefusal?.(text)) process.stderr.write(text);
    process.exit(2);
  }
  raiseHeapAtStart(argv, () => hookHeapRaisePlan(argv.slice(2), process.env, process.cwd()));
}
