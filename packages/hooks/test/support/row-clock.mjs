// TEST ONLY (MR-586 addendum 99). A tool budget whose elapsed time counts from the row's own start.
// The product counts a budget from the start of its process, because one hook call is one process
// (src/guard-clock.ts, src/front.ts frontOrigin). A test process first loads its file and runs its earlier rows, so with
// the process's age a row that needs an answer by GUARD_LAST_SEND_MS (1,750 ms) measures the machine, not the route: on a
// busy machine it fails (the first failure: guard-node-route.test.mjs, Node 22, 23 December 2026 UTC).
// Only elapsed() differs. Host, event, limit, origin and every check of the time stay the product's own. The real clock is
// covered by guard-clock.test.mjs and, in a fresh process for each route, by guard-native-feeder.test.mjs.

/** `budget` with the time since this call, or with the given reading (a row that fixes the age on purpose). */
export function rowClock(budget, elapsed) {
  const start = performance.now();
  return Object.freeze({ ...budget, elapsed: elapsed ?? (() => performance.now() - start) });
}
