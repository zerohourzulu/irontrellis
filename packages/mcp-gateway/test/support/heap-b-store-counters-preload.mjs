// Test support (--import preload, SPEC-HEAP-SELF-RAISE-05 T28 (b), Astra-Review F2): with the test condition, writes the
// store's own counters (full replays, resumes, snapshot rebuilds) to HEAPB_COUNTERS_FILE when the process exits, so a test can
// observe how a child server opened its history.
import fs from "node:fs";
const { storeCounters } = await import(process.env.HEAPB_SEAMS_URL);
process.on("exit", () => {
  fs.writeFileSync(process.env.HEAPB_COUNTERS_FILE, JSON.stringify({ fullReplays: storeCounters.fullReplays, resumes: storeCounters.resumes, snapshotRebuilds: storeCounters.snapshotRebuilds }) + "\n");
});
