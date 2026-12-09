// Test support (--import preload for a gateway server child, SPEC-HEAP-SELF-RAISE-05 T28 (a)): the process kills itself with
// SIGKILL, standing in for the system's memory kill, right after it has taken its host lease (the first look at
// gateway-host.lock.json once the file exists, operations.ts acquireHostLease) and before it serves. Writes "LEASE-KILL" to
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
