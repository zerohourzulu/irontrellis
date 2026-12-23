// The race-safe wait (item 17, step 1: STEP-1-DESIGN-02.md section 6, "Existing expectations that change"). Under L4 the hook's
// front answers before its worker has written the record, so a test that runs the hook as a process for a deny and then reads
// the history, the spool or the operator lines at once could read them before they are final. Each such file now runs its hook
// processes with this module's environment and, after each call, waits (with a named bound) until every process of its calls
// has ended: the worker and the short helper of L10 included. That is at least as strong as "the route has no worker marker"
// (L8: the worker removes its marker as it ends), and it does not depend on where the marker is kept. On today's build (one
// process per call) the wait returns at once. The processes are seen through support/step1-process-preload.mjs (NODE_OPTIONS
// --import, as the test seams' condition reaches every child), with no hold and no misbehaviour set: it only notes each process.
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readdirSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { tracked } from "./tmp.mjs";

const PRELOAD = fileURLToPath(new URL("./step1-process-preload.mjs", import.meta.url));
/** The bound of one wait: past it the test fails, named, instead of reading a history that may not be final. */
export const SETTLE_BOUND_MS = 120_000;
const sleepSync = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
const alive = (pid) => { try { process.kill(pid, 0); return true; } catch (error) { return error?.code === "EPERM"; } };

/**
 * A folder for one test file's hook calls: `env(e)` adds the preload to `e`. `settleSync(pid)` waits for the processes of ONE
 * call (the process `pid` a spawnSync started, and every process it started, by their recorded parent ids): a synchronous wait
 * must not wait for a call the test runs alongside, whose standard input this blocked event loop would never write. `settle()`
 * (asynchronous) waits for every call's processes.
 */
export function hookCalls(prefix = "hook-calls-") {
  const dir = tracked(mkdtempSync(join(tmpdir(), prefix)));
  const flag = `--import=${pathToFileURL(PRELOAD).href}`;
  const env = (e = process.env) => {
    const options = String(e.NODE_OPTIONS ?? process.env.NODE_OPTIONS ?? "").split(/\s+/).filter((o) => o !== "");
    return { ...e, NODE_OPTIONS: (options.includes(flag) ? options : [...options, flag]).join(" "), STEP1_DIR: dir };
  };
  const running = (root) => {
    const folder = join(dir, "proc");
    if (!existsSync(folder)) return [];
    const seen = readdirSync(folder).filter((n) => n.endsWith(".json")).map((n) => { try { return JSON.parse(readFileSync(join(folder, n), "utf8")); } catch { return undefined; } }).filter((x) => x !== undefined);
    const parent = new Map(seen.map((x) => [x.pid, x.ppid]));
    const ofCall = (pid) => { for (let at = pid, hops = 0; at !== undefined && hops < 16; at = parent.get(at), hops += 1) if (at === root) return true; return false; };
    return seen.filter((x) => (root === undefined || ofCall(x.pid)) && !existsSync(join(folder, `${x.pid}.ended`)) && alive(x.pid)).map((x) => x.argv.join(" "));
  };
  const fail = (root) => assert.fail(`the race-safe wait: hook processes still running after ${SETTLE_BOUND_MS / 1000} s: ${JSON.stringify(running(root))}`);
  // With step 1's front, a call's last process (the helper of L10) starts as the front leaves: the wait ends only after the call's
  // processes have been gone for 300 ms.
  const quiet = 300;
  const settleSync = (pid) => { const until = performance.now() + SETTLE_BOUND_MS; let since; while (performance.now() < until) { if (running(pid).length === 0) { since ??= performance.now(); if (performance.now() - since >= quiet) return; } else since = undefined; sleepSync(20); } fail(pid); };
  const settle = async () => { const until = performance.now() + SETTLE_BOUND_MS; let since; while (performance.now() < until) { if (running().length === 0) { since ??= performance.now(); if (performance.now() - since >= quiet) return; } else since = undefined; await new Promise((ok) => setTimeout(ok, 20)); } fail(); };
  return { dir, env, settleSync, settle };
}
