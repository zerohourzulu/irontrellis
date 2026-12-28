// Rows that depend on a time budget, on a machine that takes the time for itself (the S1 rule of the hooks' limit tests).
//
// A row that waits 40 ms, 100 ms or 1,000 ms for something fails when one slow disk call takes that long, and then it says
// nothing about the product. `measured()` runs such a row and watches this process's synchronous disk calls. When the row
// fails, the row's own rule (`invalidIf`) says whether the machine took the budget:
//
//  - the rule gives no reason: the failure is thrown as it is. It is a finding, and nothing is repeated.
//  - the rule gives a reason: the run is an INVALID MEASUREMENT. It is printed and the row runs ONCE more, from its setup.
//    A second invalid run fails the row by that name. An invalid run is never a pass. It does not clear the product either: the
//    rule knows the number of the disk calls, not their kind or size.
//
// No limit changes. A rule names a budget that the row already has. What may explain an overrun is only a stall that was measured
// (`stallOf`): the disk time beyond the MOST that the same calls took in the quiet runs (not the median, or ordinary spread would
// count as a stall), and only while their NUMBER is not above today's.
// More disk calls, or more work of the product's own, are the product's and stay a finding.
import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";

const CALLS = ["openSync", "readSync", "readFileSync", "writeSync", "writeFileSync", "appendFileSync", "fsyncSync", "fdatasyncSync", "renameSync", "linkSync", "unlinkSync", "mkdirSync", "rmSync", "copyFileSync"];
const watchers = new Set();
let depth = 0, installed;
function install() {
  const real = new Map();
  for (const name of CALLS) {
    const original = fs[name];
    const watched = function (...args) {
      if (depth > 0) return original.apply(this, args); // a call inside another one is counted once
      const start = performance.now();
      depth += 1;
      try { return original.apply(this, args); } finally { depth -= 1; const call = { name, start, end: performance.now() }; for (const w of watchers) w.push(call); }
    };
    Object.assign(watched, original);
    real.set(name, [original, watched]);
    fs[name] = watched;
  }
  syncBuiltinESMExports();
  // Only what is still this module's own is put back: another observer may have wrapped it meanwhile.
  return () => { for (const [name, [original, watched]] of real) if (fs[name] === watched) fs[name] = original; syncBuiltinESMExports(); };
}

/** Watches this process's synchronous disk calls until `stop()`. Times are performance.now() values. */
export function watchDisk() {
  const calls = [];
  if (watchers.size === 0) installed = install();
  watchers.add(calls);
  return {
    /** The disk calls between two moments: their number, their total time and the longest, each only as far as it lies inside. */
    between(from, to) {
      let count = 0, ms = 0, longest = { name: undefined, ms: 0 };
      for (const c of calls) {
        const inside = Math.min(c.end, to) - Math.max(c.start, from);
        if (inside < 0) continue;
        count += 1; ms += inside;
        if (inside > longest.ms) longest = { name: c.name, ms: inside };
      }
      return { count, ms, longest };
    },
    stop() { watchers.delete(calls); if (watchers.size === 0) { installed?.(); installed = undefined; } },
  };
}
/** The machine's part of the disk time: what goes beyond `normal.ms`, and nothing when there were more than `normal.calls` calls. */
export const stallOf = (disk, normal) => disk.count > normal.calls ? 0 : Math.max(0, disk.ms - normal.ms);
export const inWords = (disk) => `${disk.count} disk calls took ${disk.ms.toFixed(0)} ms, the longest ${disk.longest.name} ${disk.longest.ms.toFixed(0)} ms`;

/**
 * Runs `row(t, m)` as described above. `m.disk` is the watched disk; `m.invalidIf(rule)` sets the row's rule, which gets the
 * failure and returns the reason why the measurement is invalid, or undefined. Each run has its own cleanup: what the row
 * gives to `t.after` runs before the next run starts, in the order it was given.
 */
export async function measured(t, row) {
  const void_ = [];
  for (let run = 1; ; run += 1) {
    const cleanup = [], disk = watchDisk();
    let rule = () => undefined, failure, failed = false, value;
    const own = { after: (fn) => { cleanup.push(fn); } };
    const scoped = new Proxy(t, { get(target, key) {
      if (Object.hasOwn(own, key)) return own[key];
      const v = Reflect.get(target, key, target);
      return typeof v === "function" ? v.bind(target) : v;
    } });
    try { value = await row(scoped, { disk, run, invalidIf: (fn) => { rule = fn; } }); } catch (error) { failed = true; failure = error; }
    // The rule reads the watched calls, so it is asked before the cleanup adds its own.
    let reason;
    try { if (failed) reason = rule(failure); } finally { disk.stop(); }
    let cleanupFailed = false, cleanupError;
    for (const fn of cleanup) { try { await fn(scoped); } catch (error) { if (!cleanupFailed) { cleanupFailed = true; cleanupError = error; } } }
    if (!failed) { if (cleanupFailed) throw cleanupError; return value; }
    if (reason === undefined) throw failure;
    void_.push(reason);
    t.diagnostic(`INVALID MEASUREMENT, run ${run}: ${reason}. The row said: ${String(failure?.message ?? failure).split("\n")[0]}`);
    if (run === 2) assert.fail(`INVALID MEASUREMENT, twice (never a pass): the disk time explains both; compare the calls before blaming the machine: ${void_.join("; then ")}`);
  }
}
