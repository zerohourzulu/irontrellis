/**
 * SPEC-HEAP-SELF-RAISE-05 R1 and Astra-Sec finding 2 (AS-2): the start step of the irontrellis command. bin/irontrellis.mjs
 * imports this module and nothing else statically, calls startStep() first, and loads the command graph only afterwards, by
 * dynamic import. This module's dependencies are the step's (core's heap-start, start-reexec, seam-read and the test seams) and
 * the plan's (start-plan.ts, args.ts, global-options.ts, start-table.ts, heap-routes.ts): no command module and no other core
 * module. So the step removes the restart marker before any command module evaluates, and no command module evaluates in an
 * image the step replaces. test/heap-b-start-leaf.test.mjs records the marker as each module evaluates.
 */
import { LITE_MODE_REFUSAL, LITE_MODE_REFUSAL_CODE, liteModeUnsupported, nodeTooOld, raiseHeapAtStart } from "@ramex-labs/irontrellis/internal-memory/heap-start";
import { heapRaisePlan } from "./start-plan.ts";

/** A write on a history too large for this heap restarts this process in place once, with a larger --max-old-space-size, when
 * the machine has the memory; otherwise this returns. */
export function startStep(argv: readonly string[] = process.argv): void {
  // Before the command graph loads: core uses functions an older Node does not have, and would end in a stack trace.
  const old = nodeTooOld();
  if (old !== undefined) { process.stderr.write(old + "\n"); process.exit(1); }
  // MR-513: refused before the history is read or anything is written.
  if (liteModeUnsupported()) { process.stderr.write(`error: ${LITE_MODE_REFUSAL_CODE} — ${LITE_MODE_REFUSAL}\n`); process.exit(1); }
  raiseHeapAtStart(argv, () => heapRaisePlan(argv.slice(2)));
}
