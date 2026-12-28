// Temp-dir cleanup for this package's tests (Builder, 10 Nov 2026; the Coordinator's leak fix after the irontrellistest /tmp
// census: 37,800 directories left behind by test suites). `tracked(dir)` registers a directory a test made; they are all removed
// when the process of the test file ends, failed tests included. Not in a top-level `after()` hook: in a file with an `await` at its
// top level that hook runs before the tests that come later, and took their folders away (scripts/tmp-cleanup.test.mjs). A directory a test made read-only is made writable again first, so the
// removal cannot fail on permissions.
import "../../../../scripts/test-runner-only.mjs";
import { chmodSync, lstatSync, readdirSync, rmSync } from "node:fs";
import { join } from "node:path";

const dirs = new Set();

function writable(path) {
  let st;
  try { st = lstatSync(path); } catch { return; }
  if (st.isSymbolicLink()) return;
  // f21 round 3: on Windows a file a test made read-only (chmod 0400 sets the read-only attribute) cannot be removed.
  if (process.platform === "win32" && !st.isDirectory()) { try { chmodSync(path, 0o600); } catch { /* rmSync reports it */ } return; }
  if (st.isDirectory()) {
    try { chmodSync(path, 0o700); } catch { /* not ours: rmSync reports it */ }
    let names = [];
    try { names = readdirSync(path); } catch { return; }
    for (const name of names) writable(join(path, name));
  }
}

// On Windows a removal can also meet a handle a just-ended child process still holds (EBUSY, EPERM): rmSync retries there.
const RM = process.platform === "win32" ? { recursive: true, force: true, maxRetries: 20, retryDelay: 250 } : { recursive: true, force: true };
export function removeTree(dir) {
  try { rmSync(dir, RM); return; } catch { /* permissions: fix and retry */ }
  writable(dir);
  rmSync(dir, RM);
}

process.on("exit", () => { for (const d of dirs) removeTree(d); dirs.clear(); });

/** Registers `dir` for removal when this process ends and returns it unchanged. */
export function tracked(dir) {
  dirs.add(dir);
  return dir;
}
