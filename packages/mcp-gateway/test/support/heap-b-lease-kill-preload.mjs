// Test support (--import preload for a gateway server child, SPEC-HEAP-SELF-RAISE-05 T28 (c)): the process kills itself with
// SIGKILL, standing in for the system's memory kill, at the first look at gateway-host.lock.json once the file exists. Until
// batch 15 that look came after the lease was written (T28 (a)'s point then); with batch 15 it is Core's openNewFileAtName's
// identity look, right after the create and before the first byte is written, so the kill leaves an EMPTY lease (T28 (c)).
// T28 (a) now kills at the seam point "created" (heap-b-lease-created-kill-preload.mjs). Writes "LEASE-KILL" to
// HEAPB_KILL_LOG first.
import fs from "node:fs";
import path from "node:path";
import { syncBuiltinESMExports } from "node:module";
const real = { lstatSync: fs.lstatSync, existsSync: fs.existsSync };
fs.lstatSync = function (target, ...rest) {
  const r = real.lstatSync.call(fs, target, ...rest);
  if (path.basename(String(target)) === "gateway-host.lock.json" && real.existsSync.call(fs, target)) {
    fs.writeFileSync(process.env.HEAPB_KILL_LOG, "LEASE-KILL " + process.pid + "\n");
    process.kill(process.pid, "SIGKILL");
  }
  return r;
};
syncBuiltinESMExports();
