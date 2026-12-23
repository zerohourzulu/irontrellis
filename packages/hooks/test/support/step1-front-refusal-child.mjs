// TEST ONLY (Builder; Fable review A545-07, finding N1 c). A front whose time budget could not be established, started the
// way hook-launch.mjs tool() starts it: the failure value of dist/guard-clock.js handed to dist/front.js runNodeFront. The
// launcher does not reach this path on macOS or Linux in this edition (launchClient answers a public host call with the
// unverified-entry refusal), so test/step1-timeout-delivery.test.mjs starts this file in the launcher's place, with the
// harness's environment (support/step1-harness.mjs envOf: the preloads, and on macOS the private account binding).
// No host writer is passed: the front writes its refusal through its own non-blocking stream.
import { fileURLToPath } from "node:url";
import { nodeGuardBudget } from "../../dist/guard-clock.js";
import { runNodeFront } from "../../dist/front.js";

const args = process.argv.slice(2);
const launcher = fileURLToPath(new URL("../../bin/irontrellis-hook.mjs", import.meta.url));
// The product's own failure: the Node client's budget takes exactly two words, so a third gives its refusal value.
const entry = nodeGuardBudget([...args, "not-a-client-word"]);
if (!("refusal" in entry) || entry.refusal.code !== "HOOK_TIME_LIMIT") {
  process.stderr.write("step1-front-refusal-child: expected the budget failure of guard-clock.js\n");
  process.exit(70);
}
await runNodeFront(args, launcher, entry);
process.exit(71); // runNodeFront never returns
