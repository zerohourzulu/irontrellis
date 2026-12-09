// Test support (--import preload, SPEC-HEAP-SELF-RAISE-05 T28 (b)): with the test condition, sets the store's live cut hook so
// the process kills itself with SIGKILL at the cut named in HEAPB_CUT, after writing "CUT <name>" to HEAPB_KILL_LOG.
import fs from "node:fs";
const { setStoreCutHookForTests } = await import(process.env.HEAPB_SEAMS_URL);
setStoreCutHookForTests((name) => {
  if (process.env.HEAPB_CUT_SEEN !== undefined) fs.appendFileSync(process.env.HEAPB_CUT_SEEN, name + "\n");
  if (name !== process.env.HEAPB_CUT) return;
  fs.writeFileSync(process.env.HEAPB_KILL_LOG, "CUT " + name + " " + process.pid + "\n");
  process.kill(process.pid, "SIGKILL");
});
