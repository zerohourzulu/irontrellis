// Batch 15, empty-lease recovery tests (empty-lease-recovery.test.mjs T6, T7, T8, T11): one role in its own process, with the live
// seams (run with --conditions=irontrellis-test). argv: <role> <storage> <markers directory> <variant>. The parent orders the roles
// with marker files.
//   A: a b15 gateway start (acquireHostLease). variant "at-look": paused at Core's look at its EMPTY lease (inside
//      openNewFileAtName, before the look, so the look sees whatever is at the name after the pause); "after-look+created": the
//      look is taken first (A has passed it), then paused before its write; once written, A waits at the seam point "created"
//      (marking "A-written") until "R-done". Paused: marks "A-paused", waits for "A-go". Marks "A-done", waits for "end".
//      Reports { role, outcome, atEnd, nonce }.
//   S: a b15 gateway start paused right after its leftover sweep (seam point "swept", marking "S-swept") until "S-go"; then it
//      creates its lease. Marks "S-done", waits for "end". Reports { role, outcome, atEnd, nonce }.
//   R: recover-dead-host with --confirm-all-stopped (in process, the build's own function). At the seam point <variant> it marks
//      "R-at" and waits for "R-go". Marks "R-done", waits for "end". Reports its result or { refused, reason, hostOwned }, and
//      the seam points it reached.
import fs, { existsSync, readFileSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { basename, join } from "node:path";
const [role, storage, markers, variant] = process.argv.slice(2);
const seams = await import("#test-seams");
if (seams.SEAMS_LIVE !== true) throw new Error("empty-lease-race-worker: the live test seams are not loaded (--conditions=irontrellis-test)");
const HOST_LEASE = seams.HOST_LEASE;
const ops = await import("../../dist/operations.js");
const LEASE = "gateway-host.lock.json";
const mark = (name) => writeFileSync(join(markers, name), String(process.pid));
const has = (name) => existsSync(join(markers, name));
const wait = (...names) => { const until = Date.now() + 60_000; while (!names.some(has)) { if (Date.now() > until) throw new Error(role + " timed out waiting for " + names.join(" or ")); Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10); } };
const reached = [];
let report;
if (role === "A" || role === "S") {
  const real = fs.lstatSync;
  let fired = role === "S";
  fs.lstatSync = function (target, ...rest) {
    if (!fired && basename(String(target)) === LEASE) {
      let seen; try { seen = real.call(fs, target); } catch { seen = undefined; }
      if (seen?.isFile() && seen.size === 0) {
        fired = true;
        const early = variant.startsWith("after-look") ? real.call(fs, target, ...rest) : undefined;
        mark("A-paused"); wait("A-go");
        return variant.startsWith("after-look") ? early : real.call(fs, target, ...rest);
      }
    }
    return real.call(fs, target, ...rest);
  };
  syncBuiltinESMExports();
  if (role === "S") HOST_LEASE.at = (point) => { if (point === "swept") { mark("S-swept"); wait("S-go"); } };
  else if (variant.includes("created")) HOST_LEASE.at = (point) => { if (point === "created") { mark("A-written"); wait("R-done"); } };
  let lease, outcome;
  try { lease = ops.acquireHostLease(storage); outcome = "OWNS"; } catch (error) { outcome = String(error?.code ?? error); }
  HOST_LEASE.at = undefined;
  let nonce; try { nonce = lease === undefined ? undefined : JSON.parse(readFileSync(join(storage, LEASE), "utf8")).nonce; } catch { nonce = undefined; }
  mark(role + "-done"); wait("end");
  let atEnd = "NO_LEASE";
  if (lease) { try { lease.assertOwned(); atEnd = "OWNS"; } catch (error) { atEnd = String(error?.code ?? error); } }
  report = { role, outcome, atEnd, ...(nonce === undefined ? {} : { nonce }) };
  try { lease?.release(); } catch { /* not this start's */ }
} else if (role === "R") {
  HOST_LEASE.at = (point) => { reached.push(point); if (point === variant) { mark("R-at"); wait("R-go"); } };
  try { report = { role, ...ops.recoverDeadHost(storage, { confirmAllStopped: true }) }; }
  catch (error) { report = { role, refused: String(error?.code ?? error), reason: error?.reason, ...(error?.hostOwned === undefined ? {} : { hostOwned: error.hostOwned }) }; }
  HOST_LEASE.at = undefined;
  mark("R-done"); wait("end");
  report = { ...report, reached };
} else throw new Error("empty-lease-race-worker: unknown role " + role);
process.stdout.write(JSON.stringify(report));
