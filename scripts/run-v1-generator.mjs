#!/usr/bin/env node
/**
 * Runs the frozen format-1 generator (conformance/v1/generate.mjs) and removes the scratch files it leaves behind.
 *
 *   node scripts/run-v1-generator.mjs            # pnpm conformance:generate
 *   node scripts/run-v1-generator.mjs --check
 *
 * Since 9 Nov 2026 the frozen generator stops at DISPOSITIONS_REQUIRED under the current default version set, so
 * `pnpm conformance:check` no longer runs it: scripts/check-v1-conformance.mjs checks the frozen bytes and edition 2.
 *
 * The generator is hash-pinned in conformance/FROZEN.sha256, so it cannot be fixed in place. It writes two things
 * outside its outputs (KNOWN-ISSUES 19):
 *  - conformance/v1/.work/, its store directory, which it removes only when a run reaches the end; the expected
 *    `--check` failure at replay/v1/rejects-shortened-migrated-prefix leaves it inside the frozen tree, and
 *    check-frozen-vectors then reports every file in it as UNEXPECTED;
 *  - the `.migrated` fence marker migrateHistory writes beside its source, the tracked legacy fixture in the frozen
 *    packages/reference-0.2. A marker left there makes the next run fail with HISTORY_EXISTS.
 *
 * Only what this run created is removed:
 *  - one run at a time: an exclusive lock file (created with O_EXCL) holds this run's token; a second run refuses;
 *  - either scratch path existing before the run is refused, never deleted: it may be another run's files or the
 *    evidence of a crash; the message says what to check and remove by hand;
 *  - the generator runs as a child; SIGINT, SIGTERM and SIGHUP are passed to it, the wrapper waits for it to exit,
 *    removes the scratch and its lock, and then ends by the same signal. A SIGKILL cannot be cleaned up: the lock and
 *    the scratch stay, and the next run refuses with the paths to remove.
 * The exit code is the generator's (or the signal's).
 */
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { closeSync, lstatSync, openSync, readFileSync, rmSync, unlinkSync, writeSync } from "node:fs";
import { constants } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const WORK = "conformance/v1/.work";
const MARKER = "packages/reference-0.2/tests/fixtures/handover-history.jsonl.migrated";
const LOCK = ".run-v1-generator.lock";
const at = (path) => join(ROOT, path);
const fail = (message) => { console.error(`run-v1-generator: ${message}`); process.exit(2); };

// One run at a time: the lock is created exclusively and holds this run's token.
const token = `${JSON.stringify({ pid: process.pid, nonce: randomBytes(8).toString("hex"), startedAt: new Date().toISOString() })}\n`;
let lockFd;
try {
  lockFd = openSync(at(LOCK), "wx", 0o600);
} catch (error) {
  if (error?.code !== "EEXIST") throw error;
  let holder = "";
  try { holder = readFileSync(at(LOCK), "utf8").trim(); } catch { /* unreadable: say nothing more */ }
  fail(`${LOCK} exists${holder === "" ? "" : ` (${holder})`}: another run is active, or one was killed before it could clean up. `
    + `If no run is active, check and remove by hand: ${LOCK}, ${WORK}, ${MARKER}.`);
}
writeSync(lockFd, token);
closeSync(lockFd);
const releaseLock = () => {
  try { if (readFileSync(at(LOCK), "utf8") === token) unlinkSync(at(LOCK)); } catch { /* already gone */ }
};

// Scratch from before this run is never ours to delete. lstat, not existsSync: an entry of any kind counts, a symlink
// too (a dangling one included, which existsSync would report as absent and the cleanup would then remove).
const present = (path) => { try { lstatSync(at(path)); return true; } catch (error) { if (error?.code === "ENOENT") return false; throw error; } };
const leftover = [WORK, MARKER].filter(present);
if (leftover.length > 0) {
  releaseLock();
  fail(`${leftover.join(" and ")} existed before this run (an earlier run that was killed, or another tool's files); `
    + "nothing was run or removed. Check and remove by hand, then retry.");
}

let received;
const child = spawn(process.execPath, [at("conformance/v1/generate.mjs"), ...process.argv.slice(2)], { cwd: ROOT, stdio: "inherit" });
const SIGNALS = ["SIGINT", "SIGTERM", "SIGHUP"];
const forward = (signal) => {
  received ??= signal;
  try { child.kill(signal); } catch { /* already exited */ }
};
for (const signal of SIGNALS) process.on(signal, forward);

const finish = (status) => {
  // Preflight found neither path and the lock kept other runs out: whatever is there now, this run's child created.
  for (const path of [WORK, MARKER]) rmSync(at(path), { recursive: true, force: true });
  releaseLock();
  if (received !== undefined) {
    // End by the signal that stopped the run, as the shell expects (128 + n where signals cannot be raised again).
    for (const signal of SIGNALS) process.removeAllListeners(signal);
    try { process.kill(process.pid, received); } catch { /* not raisable here */ }
    process.exit(128 + (constants.signals[received] ?? 1));
  }
  process.exit(status);
};
child.on("error", (error) => { console.error(`run-v1-generator: cannot run the generator: ${error.message}`); finish(1); });
child.on("exit", (code, signal) => finish(code ?? 128 + (constants.signals[signal] ?? 1)));
