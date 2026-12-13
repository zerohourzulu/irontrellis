// Test support (--import preload for a gateway server child, SPEC-HEAP-SELF-RAISE-05 T28 (a)): the process kills itself with
// SIGKILL, standing in for the system's memory kill, right after it has taken its host lease and before it serves: at
// acquireHostLease's seam point "created" (operations.ts), once the lease is created, written and fsynced (POSIX: and its
// folder fsynced), before the lease's identity look and final ownership check. The point is named by meaning, so a helper's
// own look at the lease's name cannot move it (batch 15: Core's openNewFileAtName looks at the name while the lease is still
// empty; that earlier point is T28 (c), heap-b-lease-kill-preload.mjs). Writes "LEASE-KILL" to HEAPB_KILL_LOG first.
// Needs --conditions=irontrellis-test: the gateway's live seams (test/support/seams-live.mjs).
import fs from "node:fs";
const seams = await import("#test-seams");
if (seams.SEAMS_LIVE !== true) throw new Error("heap-b-lease-created-kill-preload: the live test seams are not loaded (--conditions=irontrellis-test)");
seams.HOST_LEASE.at = (point) => {
  if (point !== "created") return;
  fs.writeFileSync(process.env.HEAPB_KILL_LOG, "LEASE-KILL created " + process.pid + "\n");
  process.kill(process.pid, "SIGKILL");
};
