// Another program that writes to the same history, as an owner command does: it holds the history's writer lock for <hold> ms,
// <rounds> times, with <gap> ms between. It prints "held" each time it has the lock. argv: <history> <hold> [<rounds> <gap>].
import { writeSync } from "node:fs";
import { openHistoryStore } from "@ramex-labs/irontrellis";

const [history, hold, rounds = "1", gap = "0"] = process.argv.slice(2);
const sleep = (ms) => { if (Number(ms) > 0) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, Number(ms)); };
const store = openHistoryStore(history, { witness: false, lockTimeoutMs: 5000 });
for (let round = 0; round < Number(rounds); round++) {
  if (round > 0) sleep(gap);
  store.withExclusiveWriter(() => { writeSync(1, "held\n"); sleep(hold); });
}
store.close();
