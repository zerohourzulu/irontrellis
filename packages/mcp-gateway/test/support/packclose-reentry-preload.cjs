// B3-S1-PACKCLOSE-01 re-entry control (test only): preloaded into the CLI gateway process with --require. After stdin ends,
// it counts opens of the case history (a pack at close opens the history once) and sends this process SIGTERM on the next
// turn of the event loop, while the first close is still in its awaits, as an MCP client's close does. At exit it prints
// HISTORY_OPENS_AT_CLOSE <n> to stderr. It changes no product behaviour: fs.openSync is wrapped only to count.
const fs = require("node:fs");
const { syncBuiltinESMExports } = require("node:module");
let closing = false, opens = 0;
const openSync = fs.openSync;
fs.openSync = function counted(path, ...rest) { if (closing && typeof path === "string" && path.endsWith("history.jsonl")) opens += 1; return openSync.call(this, path, ...rest); };
syncBuiltinESMExports();
// PACKCLOSE_NO_SIGTERM=1: the baseline (stdin's end alone), for the count one close makes.
process.stdin.once("end", () => { closing = true; if (process.env.PACKCLOSE_NO_SIGTERM !== "1") setImmediate(() => process.kill(process.pid, "SIGTERM")); });
// PACKCLOSE_EXPIRE_IN_PACK=1 (PCQ-88E-03 notice-shape row): after stdin ends, performance.now() reads 1e9 ms later only when the
// caller is close-budget.js (every budget check since PCQ-200-01 structural); the deadline itself (computed in operations-pack.js)
// uses the real clock. So the first budget check is already past it: a deterministic deferral before recovery, nothing packed.
if (process.env.PACKCLOSE_EXPIRE_IN_PACK === "1") {
  const now = performance.now.bind(performance);
  process.stdin.once("end", () => { performance.now = () => (closing && /[\\/]close-budget\.js:/.test(new Error().stack ?? "") ? now() + 1e9 : now()); });
}
// PACKCLOSE_EXPIRE_IN_OPERATIONS=1 (PCQ-200-01 whole path): after stdin ends, the performance.now() read from operations-pack.js (the
// deadline) is real and every budget check after it (close-budget.js, since PCQ-200-01 structural) reads 1e9 ms later, so the
// first check (before the storage generation proof and the barrier index's root listing) finds the deadline past. Directory
// listings made after that point are counted and printed at exit.
let lateListings = -1;
if (process.env.PACKCLOSE_EXPIRE_IN_OPERATIONS === "1") {
  const now = performance.now.bind(performance); let fromOps = 0, late = false;
  process.stdin.once("end", () => {
    lateListings = 0;
    performance.now = () => {
      const stack = new Error().stack ?? "";
      if (closing && /[\\/]operations-pack\.js:/.test(stack)) fromOps += 1;
      if (closing && fromOps >= 1 && /[\\/]close-budget\.js:/.test(stack)) late = true;
      return late ? now() + 1e9 : now();
    };
    const readdirSync = fs.readdirSync, opendirSync = fs.opendirSync;
    fs.readdirSync = function counted(...a) { if (late) lateListings += 1; return readdirSync.apply(this, a); };
    fs.opendirSync = function counted(...a) { if (late) lateListings += 1; return opendirSync.apply(this, a); };
    syncBuiltinESMExports();
  });
}
process.on("exit", () => { try { fs.writeSync(2, `HISTORY_OPENS_AT_CLOSE ${opens}\n`); if (lateListings >= 0) fs.writeSync(2, `LISTINGS_AFTER_DEADLINE ${lateListings}\n`); } catch { /* stderr gone */ } });
