// Another program that writes to the same history, as an owner command does: it holds the history's writer lock for <hold> ms.
// It prints "held" once it has the lock. argv: <history> <hold>.
import { writeSync } from "node:fs";
import { openHistoryStore } from "@ramex-labs/irontrellis";

const [history, hold] = process.argv.slice(2);
const store = openHistoryStore(history, { witness: false, lockTimeoutMs: 5000 });
store.withExclusiveWriter(() => { writeSync(1, "held\n"); Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, Number(hold)); });
store.close();
