// MR-475 item 3 (named for Astra): every asynchronous child process of a core test is bound to that test. A child that never
// ends used to hold the run open (a helper that only awaited 'close' or 'exit', with no bound). Here each child is killed when
// its bound runs out (`limitMs`), or when its test is cancelled (`signal`, the test's t.signal), together with the processes it
// started: on POSIX it is started as the leader of its own process group (detached) and the whole group is killed; on Windows
// its tree (taskkill /T /F). Either way the wait REJECTS naming the command (the program and its first arguments), so a hang
// fails its own test, named, instead of stalling the run. Its twins: packages/{hooks,cli,core}/test/support/bounded-child.mjs (the same file).
// MR-475 addendum: spawnSyncBounded gives a synchronous child the same rule: a timeout that kills it, and a hang that is named.
import "../../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { basename, join } from "node:path";

const WINDOWS = process.platform === "win32";
/** The default bound of one child (one CLI or hook call; a caller that waits longer passes its own). */
export const CHILD_LIMIT_MS = 120_000;
/** The bound of the Windows tree kill (killTree: taskkill /T /F runs first, then child.kill); tests that time a kill include it. */
export const TASKKILL_LIMIT_MS = 10_000;
/**
 * MR-477 item 3: after the bound (or the cancel) killed the child, the wait for its 'close' is bounded too: a process it started
 * that left its group (or, on Windows, its tree) may hold its output open, so 'close' may never come. Past this the wait settles,
 * named: the child's end was not confirmed.
 */
export const CLOSE_AFTER_KILL_MS = 5_000;

/** What a hang report names: the program and its first arguments (long ones shortened). */
export function commandLine(command, args = []) {
  const shown = [basename(String(command)), ...args.slice(0, 8).map(String)].map((a) => (a.length > 96 ? a.slice(0, 93) + "..." : a));
  return shown.join(" ") + (args.length > 8 ? " ..." : "");
}

/** Kills `child` and what it started: its process group on POSIX (when it leads one), its tree on Windows. */
export function killTree(child, group = !WINDOWS) {
  if (child.pid === undefined) return;
  if (WINDOWS) {
    spawnSync(join(process.env.SystemRoot ?? "C:\\Windows", "System32", "taskkill.exe"), ["/T", "/F", "/PID", String(child.pid)], { stdio: "ignore", windowsHide: true, timeout: TASKKILL_LIMIT_MS });
    try { child.kill("SIGKILL"); } catch { /* gone */ }
    return;
  }
  if (group) { try { process.kill(-child.pid, "SIGKILL"); return; } catch { /* no such group: the child alone */ } }
  try { child.kill("SIGKILL"); } catch { /* gone */ }
}

/**
 * spawn(), bound to its test. `child.ended` resolves { code, signal } at 'close', or rejects naming the command when the bound
 * (`limitMs`, or the test's `signal`) killed the child and its group. A caller that kills the child itself sees it end as usual.
 */
export function spawnBounded(command, args = [], options = {}, { limitMs = CHILD_LIMIT_MS, signal, what } = {}) {
  const group = !WINDOWS && options.detached !== false;
  const child = spawn(command, args, { ...options, detached: group || options.detached === true });
  const name = what ?? commandLine(command, args);
  let cause, unconfirmed, settleUnconfirmed;
  // The group is killed even when its leader has already exited: a member that holds the pipes keeps 'close' from coming.
  // MR-477 item 3: then the wait for 'close' is bounded (CLOSE_AFTER_KILL_MS) and settles as "end not confirmed".
  const stop = (why) => { if (cause !== undefined) return; cause = why; killTree(child, group); unconfirmed = setTimeout(() => settleUnconfirmed?.(), CLOSE_AFTER_KILL_MS); };
  const timer = setTimeout(() => stop(`ran past its bound of ${limitMs} ms`), limitMs);
  const onAbort = () => stop("was still running when its test was cancelled");
  if (signal?.aborted) onAbort(); else signal?.addEventListener("abort", onAbort, { once: true });
  const release = () => { clearTimeout(timer); clearTimeout(unconfirmed); signal?.removeEventListener("abort", onAbort); };
  child.command = name;
  child.ended = new Promise((resolve, reject) => {
    settleUnconfirmed = () => {
      release();
      // MR-479: only the attempt is known here, so the words say "termination was requested", never "was killed". On Windows the
      // bounded taskkill /T /F wait (killTree: spawnSync, at most 10 s) runs first, then child.kill; this wait starts after both.
      reject(new Error(`the child process ${cause}; its termination was requested (with its process group, or its tree on Windows), but its end was not confirmed within ${CLOSE_AFTER_KILL_MS / 1000} s (a process it started may still hold its output open): ${name}`));
      // Our ends of its pipes are released, so a process that still holds the other ends cannot keep this run open.
      for (const stream of [child.stdin, child.stdout, child.stderr]) { try { stream?.destroy(); } catch { /* closed */ } }
    };
    child.once("close", (code, sig) => {
      release();
      if (cause !== undefined) reject(new Error(`the child process ${cause} and was killed with its process group: ${name}`));
      else resolve({ code, signal: sig });
    });
    child.once("error", (error) => { if (child.pid === undefined) { release(); reject(new Error(`the child process could not be started (${error.code ?? error.message}): ${name}`)); } });
  });
  child.ended.catch(() => undefined); // a caller that awaits it sees the rejection; an unawaited one never crashes the run
  return child;
}

/**
 * Runs a child to its end, collecting its output (UTF-8): { code, signal, stdout, stderr, pid }. `input`, when given, is written
 * to its stdin and stdin closed; otherwise stdin is left as `options.stdio` makes it. Rejects naming the command on a hang.
 */
export async function runBounded(command, args = [], options = {}, { input, ...bound } = {}) {
  const child = spawnBounded(command, args, options, bound);
  let stdout = "", stderr = "";
  child.stdout?.setEncoding("utf8").on("data", (s) => { stdout += s; });
  child.stderr?.setEncoding("utf8").on("data", (s) => { stderr += s; });
  if (input !== undefined) child.stdin?.end(input);
  const { code, signal } = await child.ended;
  return { code, signal, stdout, stderr, pid: child.pid };
}

/** The default bound of one synchronous child (one CLI or hook call); heavy calls pass up to 120 s, with their reason. */
export const SYNC_LIMIT_MS = 60_000;
/**
 * MR-475 addendum: spawnSync, bounded: the options' own `timeout`, else `limitMs`; on expiry the child is killed (SIGKILL unless
 * the options name another signal), and an assertion NAMES the hang (the program and its first arguments). spawnSync's result.
 */
export function spawnSyncBounded(command, args = [], options = {}, limitMs = SYNC_LIMIT_MS) {
  const ms = options?.timeout ?? limitMs;
  const r = spawnSync(command, args, { ...options, timeout: ms, killSignal: options?.killSignal ?? "SIGKILL" });
  assert.notEqual(r.error?.code, "ETIMEDOUT", `the child hung past ${ms / 1000} s and was killed: ${commandLine(command, args)}`);
  return r;
}
