// Test support (--import preload, Astra-Review F1): counts this process's file calls on the path in HEAPB_WATCH_PATH (opens,
// reads of whole files and stats) and writes the counts to HEAPB_WATCH_OUT at exit.
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
const watched = process.env.HEAPB_WATCH_PATH, counts = {};
for (const name of ["openSync", "readFileSync", "statSync", "lstatSync", "existsSync"]) {
  const orig = fs[name];
  fs[name] = function (target, ...rest) { if (String(target) === watched) counts[name] = (counts[name] ?? 0) + 1; return orig.call(this, target, ...rest); };
}
syncBuiltinESMExports();
process.on("exit", () => { fs.writeFileSync(process.env.HEAPB_WATCH_OUT, JSON.stringify(counts) + "\n"); });
