// TEST ONLY (item 17, step 1, S12 and S13): runs one hook event in THIS process (runHook, as the worker runs it) and prints
// {reply, counters} as JSON: the reply and Core's store counters for the call (full replays and resumes: each open of the
// history is one or the other). Run as a child with the project's own homes in its environment, so the operator lines go there.
//   node support/step1-counts-driver.mjs '<json>'   with {agent, event, payload, cwd, scenario?}
// scenario "spool": the first signature of the refusal waits 600 ms, so the recording passes its 250 ms budget and the refusal
// is spooled (as support/f25-hook-driver.mjs's "spool").
import { resetRefusalRateLimitsForTests, resetStoreCountersForTests, setH2AwaitHook, storeCounters } from "@ramex-labs/irontrellis/test-seams";
import { PROTOCOLS, runHook } from "../../dist/index.js";

const input = JSON.parse(process.argv[2]);
const SIGN = "execution/guardedSigner/signHash:1";
try {
  if (input.scenario === "spool") {
    let delayed = false;
    setH2AwaitHook((name) => {
      if (name !== SIGN || delayed) return undefined;
      delayed = true;
      return new Promise((resolve) => setTimeout(resolve, 600));
    });
  }
  resetRefusalRateLimitsForTests();
  resetStoreCountersForTests();
  const reply = await runHook(PROTOCOLS[input.agent], input.event, input.payload, { env: process.env, cwd: input.cwd, now: () => Date.now() });
  process.stdout.write(JSON.stringify({ reply, counters: { fullReplays: storeCounters.fullReplays, resumes: storeCounters.resumes } }));
} finally { setH2AwaitHook(undefined); }
