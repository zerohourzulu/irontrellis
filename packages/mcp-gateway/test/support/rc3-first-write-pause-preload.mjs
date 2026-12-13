// Batch 15, empty-lease-recovery.test.mjs T12 (--import preload for an rc.3 gateway child): the OLDER creator paused where it really
// pauses. rc.3's lease create goes from its exclusive open straight to its write (rc.3 data.ts:286-291; on Windows operations.ts:491-493),
// with no look at the name in between, so the pause is the first fs.writeFileSync to the descriptor fs.openSync returned for
// gateway-host.lock.json. Marks "A-paused" in B15_MARKERS and waits for "A-go" (at most 60 s), then writes.
import fs, { existsSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import { syncBuiltinESMExports } from "node:module";
const markers = process.env.B15_MARKERS;
const open = fs.openSync, write = fs.writeFileSync;
let leaseFd, paused = false;
fs.openSync = function (path, ...rest) { const fd = open.call(fs, path, ...rest); if (basename(String(path)) === "gateway-host.lock.json") leaseFd = fd; return fd; };
fs.writeFileSync = function (target, ...rest) {
  if (!paused && typeof target === "number" && target === leaseFd) {
    paused = true;
    writeFileSync(join(markers, "A-paused"), String(process.pid));
    const until = Date.now() + 60_000;
    while (!existsSync(join(markers, "A-go")) && Date.now() < until) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10);
  }
  return write.call(fs, target, ...rest);
};
syncBuiltinESMExports();
